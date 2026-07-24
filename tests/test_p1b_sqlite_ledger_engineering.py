"""P1-B: SQLite ledger concurrency, crash recovery, outbox worker (reference-grade)."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import textwrap
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pytest

from scope.hash import attach_hash
from scope.ledger_sinks import DeliveringSink, LedgerDeliveryError, LedgerSink
from scope.sqlite_ledger import SCHEMA_VERSION, SqliteScopeLedger


class _FailingRemote(LedgerSink):
    @property
    def is_remote(self) -> bool:
        return True

    def append(self, event: dict, *, fail_closed: bool = False) -> None:
        raise LedgerDeliveryError("remote unavailable")


class _FlakyRemote(LedgerSink):
    def __init__(self) -> None:
        self.calls = 0

    @property
    def is_remote(self) -> bool:
        return True

    def append(self, event: dict, *, fail_closed: bool = False) -> None:
        self.calls += 1
        if self.calls < 3:
            raise LedgerDeliveryError("transient")


def test_sqlite_schema_version_bootstrapped(tmp_path: Path) -> None:
    ledger = SqliteScopeLedger(tmp_path / "led.sqlite")
    ver = ledger._conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()[
        "v"
    ]
    assert int(ver) == SCHEMA_VERSION
    cols = {
        r["name"] for r in ledger._conn.execute("PRAGMA table_info(outbox)").fetchall()
    }
    assert "dead_lettered_at" in cols
    assert "ack_json" in cols
    ledger.close()


def test_sqlite_migration_from_legacy_outbox(tmp_path: Path) -> None:
    db = tmp_path / "legacy.sqlite"
    conn = sqlite3.connect(str(db))
    conn.executescript(
        """
        CREATE TABLE ledger_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            tenant_id TEXT NOT NULL DEFAULT 'default',
            event_type TEXT NOT NULL,
            event_json TEXT NOT NULL,
            event_hash TEXT NOT NULL UNIQUE,
            previous_event_hash TEXT NOT NULL,
            idempotency_key TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            tenant_id TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            delivered_at TEXT,
            attempts INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE auth_artifacts (
            artifact_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            artifact_type TEXT NOT NULL,
            artifact_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL,
            description TEXT NOT NULL
        );
        INSERT INTO schema_migrations VALUES (1, '2020-01-01T00:00:00Z', 'legacy');
        """
    )
    conn.commit()
    conn.close()

    ledger = SqliteScopeLedger(db)
    cols = {
        r["name"] for r in ledger._conn.execute("PRAGMA table_info(outbox)").fetchall()
    }
    assert "dead_lettered_at" in cols
    assert "next_attempt_at" in cols
    ver = ledger._conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()[
        "v"
    ]
    assert int(ver) >= 3
    ledger.close()


def test_sqlite_crash_recovery_no_partial_auth_tx(tmp_path: Path, monkeypatch) -> None:
    db = tmp_path / "crash.sqlite"
    ledger = SqliteScopeLedger(db)

    import scope.sqlite_ledger as mod

    real_attach = mod.attach_hash

    def boom(data, field):
        if field == "event_hash":
            raise RuntimeError("simulated crash before commit")
        return real_attach(data, field)

    monkeypatch.setattr(mod, "attach_hash", boom)
    decision = attach_hash({"decision_id": "d1", "decision": {}}, "decision_hash")
    grant = attach_hash(
        {"grant_id": "g1", "source": {"packet_id": "p1"}, "authorization": {}},
        "grant_hash",
    )
    with pytest.raises(RuntimeError, match="simulated crash"):
        ledger.persist_auth_transaction(decision=decision, grant=grant)

    assert ledger.load_auth_artifact("g1") is None
    assert ledger.load_auth_artifact("d1") is None
    count = ledger._conn.execute("SELECT COUNT(*) AS c FROM ledger_events").fetchone()["c"]
    assert count == 0
    ledger.close()


def test_sqlite_multiprocess_cardinality_no_overconsume(tmp_path: Path) -> None:
    db = tmp_path / "mp.sqlite"
    # Create schema first.
    bootstrap = SqliteScopeLedger(db)
    bootstrap.close()

    worker = textwrap.dedent(
        f"""
        from scope.sqlite_ledger import SqliteScopeLedger
        ledger = SqliteScopeLedger(r"{db}")
        result = ledger.try_consume_grant_use("SCOPE-GRANT-MP", max_uses=1)
        print("OK" if result.get("consumed") else "NO")
        ledger.close()
        """
    )
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", worker],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(8)
    ]
    outcomes = []
    for proc in procs:
        out, _err = proc.communicate(timeout=30)
        outcomes.append(out.strip())
    assert outcomes.count("OK") == 1
    ledger = SqliteScopeLedger(db)
    assert ledger.grant_use_count("SCOPE-GRANT-MP") == 1
    ledger.close()


def test_outbox_dead_letter_after_max_attempts(tmp_path: Path) -> None:
    remote = _FailingRemote()
    delivering = DeliveringSink([], mode=None)
    delivering.remote_sinks = [remote]
    delivering.local_sinks = []
    ledger = SqliteScopeLedger(tmp_path / "ob.sqlite", delivering_sink=delivering)
    # Seed outbox row directly.
    event = attach_hash(
        {
            "event_id": "SCOPE-EVT-OB1",
            "event_type": "grant_issued",
            "previous_event_hash": SqliteScopeLedger.GENESIS_HASH,
            "grant_id": "g1",
        },
        "event_hash",
    )
    ledger._conn.execute(
        "INSERT INTO outbox (event_id, tenant_id, payload_json, created_at, attempts) "
        "VALUES (?, ?, ?, ?, 0)",
        (event["event_id"], "default", json.dumps(event), "2020-01-01T00:00:00Z"),
    )
    ledger._conn.commit()

    for _ in range(3):
        ledger.process_outbox(max_attempts=3, base_backoff_seconds=0.0)

    dead = ledger.outbox_dead_letters()
    assert len(dead) == 1
    assert dead[0]["attempts"] >= 3
    assert dead[0]["last_error"]
    ledger.close()


def test_outbox_ack_persistence_on_success(tmp_path: Path) -> None:
    class _OkRemote(LedgerSink):
        @property
        def is_remote(self) -> bool:
            return True

        def append(self, event: dict, *, fail_closed: bool = False) -> None:
            return None

    delivering = DeliveringSink([])
    delivering.remote_sinks = [_OkRemote()]
    ledger = SqliteScopeLedger(tmp_path / "ack.sqlite", delivering_sink=delivering)
    event = attach_hash(
        {
            "event_id": "SCOPE-EVT-ACK1",
            "event_type": "grant_issued",
            "previous_event_hash": SqliteScopeLedger.GENESIS_HASH,
        },
        "event_hash",
    )
    ledger._conn.execute(
        "INSERT INTO outbox (event_id, tenant_id, payload_json, created_at) "
        "VALUES (?, ?, ?, ?)",
        (event["event_id"], "default", json.dumps(event), "2020-01-01T00:00:00Z"),
    )
    ledger._conn.commit()
    result = ledger.process_outbox()
    assert result["delivered"] == 1
    row = ledger._conn.execute(
        "SELECT delivered_at, ack_json FROM outbox WHERE event_id = ?",
        (event["event_id"],),
    ).fetchone()
    assert row["delivered_at"]
    ack = json.loads(row["ack_json"])
    assert ack["delivery_state"] == "delivered"
    ledger.close()
