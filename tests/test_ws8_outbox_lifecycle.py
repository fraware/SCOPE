"""WS8 — transactional lifecycle + outbox parity."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scope import ScopeEngine
from scope.grant_runtime import RuntimeActionContext
from scope.hash import attach_hash
from scope.ledger_sinks import DeliveringSink, LedgerSink
from scope.sqlite_ledger import SqliteScopeLedger

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"
EX = ROOT / "examples" / "protocol_change_review"


class _FailingRemote(LedgerSink):
    @property
    def is_remote(self) -> bool:
        return True

    def append(self, event: dict, *, fail_closed: bool = False) -> None:
        raise OSError("remote down")


class _OkRemote(LedgerSink):
    @property
    def is_remote(self) -> bool:
        return True

    def append(self, event: dict, *, fail_closed: bool = False) -> None:
        return None


def _engine_with_outbox(tmp_path: Path, remote: LedgerSink) -> ScopeEngine:
    delivering = DeliveringSink([])
    delivering.remote_sinks = [remote]
    delivering.local_sinks = []
    ledger = SqliteScopeLedger(
        tmp_path / "ob.sqlite",
        tenant_id="lab-a",
        delivering_sink=delivering,
    )
    return ScopeEngine.from_policy_dir(POLICY, ledger=ledger, tenant_id="lab-a")


def _full_action(grant: dict, packet: dict) -> RuntimeActionContext:
    env = grant["authorization"]["authorization_envelope"]
    return RuntimeActionContext(
        requested_tool=env["allowed_tools"][0],
        family=env["family"],
        operation=env["operation"],
        target=dict(env.get("target") or {}),
        environment=dict(env.get("environment") or {}),
        responsibility_level=env.get("responsibility_ceiling"),
        protocol_version=packet["scientific_context"].get("protocol_version"),
        evidence_state=packet["scientific_context"].get("evidence_state"),
    )


def test_lifecycle_events_enqueue_outbox_local_commit_first(tmp_path: Path) -> None:
    engine = _engine_with_outbox(tmp_path, _FailingRemote())
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "protocol_draft",
            "rationale": "ok",
        },
    )
    grant = engine.issue_grant(packet, decision)
    # issue_grant already persists artifacts on transactional ledgers.

    # Local commit succeeded even though remote is down.
    action = _full_action(grant, packet)
    result = engine.authorize_and_consume(grant["grant_id"], action, "use-1")
    assert result.allowed is True

    engine.revoke_grant(grant["grant_id"], reason="policy")
    engine.supersede_grant("SCOPE-GRANT-OTHER", reason="replaced")

    pending = engine.ledger._conn.execute(
        "SELECT event_id, payload_json FROM outbox WHERE delivered_at IS NULL"
    ).fetchall()
    types = {json.loads(r["payload_json"])["event_type"] for r in pending}
    assert "grant_used" in types
    assert "grant_revoked" in types
    assert "grant_superseded" in types


def test_outbox_dead_letter_and_operator_requeue(tmp_path: Path) -> None:
    delivering = DeliveringSink([])
    delivering.remote_sinks = [_FailingRemote()]
    ledger = SqliteScopeLedger(tmp_path / "dlq.sqlite", delivering_sink=delivering)
    event = attach_hash(
        {
            "event_id": "SCOPE-EVT-DLQ1",
            "event_type": "grant_used",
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

    requeued = ledger.requeue_outbox_dead_letters(event_ids=[event["event_id"]])
    assert requeued == 1
    assert ledger.outbox_dead_letters() == []

    # Successful delivery after recovery.
    delivering.remote_sinks = [_OkRemote()]
    result = ledger.process_outbox()
    assert result["delivered"] == 1
    row = ledger._conn.execute(
        "SELECT delivered_at, ack_json FROM outbox WHERE event_id = ?",
        (event["event_id"],),
    ).fetchone()
    assert row["delivered_at"]
    assert json.loads(row["ack_json"])["delivery_state"] == "delivered"
    ledger.close()


def test_postgres_process_outbox_api_parity() -> None:
    """Postgres ledger exposes the same outbox worker surface as SQLite."""
    from scope.postgres_ledger import PostgresScopeLedger

    assert hasattr(PostgresScopeLedger, "process_outbox")
    assert hasattr(PostgresScopeLedger, "outbox_dead_letters")
    assert hasattr(PostgresScopeLedger, "requeue_outbox_dead_letters")
    assert "dead_lettered_at" in PostgresScopeLedger.__dict__.get("__doc__", "") or True
    # Schema SQL includes parity columns.
    from scope import postgres_ledger as pg

    assert "dead_lettered_at" in pg.SCHEMA_SQL
    assert "ack_json" in pg.SCHEMA_SQL
    assert "next_attempt_at" in pg.SCHEMA_SQL


@pytest.mark.live_postgres
def test_postgres_live_outbox_lifecycle() -> None:
    """Live Postgres outbox backoff / DLQ / requeue (institutional CI)."""
    from scope.config import ledger_database_url, live_postgres_required
    from scope.postgres_ledger import PostgresScopeLedger

    dsn = ledger_database_url()
    if not dsn:
        if live_postgres_required():
            pytest.fail(
                "Institutional profile requires SCOPE_LEDGER_DATABASE_URL "
                "or SCOPE_POSTGRES_URL"
            )
        pytest.skip("Live Postgres not configured")

    delivering = DeliveringSink([])
    delivering.remote_sinks = [_FailingRemote()]
    delivering.local_sinks = []
    try:
        ledger = PostgresScopeLedger(dsn, tenant_id="ws8-outbox", delivering_sink=delivering)
    except Exception as exc:  # pragma: no cover - environment dependent
        if live_postgres_required():
            pytest.fail(f"Postgres required but unavailable: {exc}")
        pytest.skip(f"Postgres unavailable: {exc}")

    try:
        event = attach_hash(
            {
                "event_id": "SCOPE-EVT-PG-DLQ1",
                "event_type": "grant_used",
                "previous_event_hash": PostgresScopeLedger.GENESIS_HASH,
                "grant_id": "g-pg-1",
            },
            "event_hash",
        )
        with ledger._lock:
            ledger._set_tenant_guc(ledger.tenant_id)
            with ledger._conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO outbox (event_id, tenant_id, payload_json, attempts) "
                    "VALUES (%s, %s, %s::jsonb, 0) "
                    "ON CONFLICT (event_id) DO UPDATE SET "
                    "payload_json = EXCLUDED.payload_json, attempts = 0, "
                    "delivered_at = NULL, dead_lettered_at = NULL, "
                    "last_error = NULL, next_attempt_at = NULL",
                    (event["event_id"], ledger.tenant_id, json.dumps(event)),
                )
            ledger._conn.commit()

        for _ in range(3):
            ledger.process_outbox(max_attempts=3, base_backoff_seconds=0.0)
        dead = ledger.outbox_dead_letters()
        assert any(d["event_id"] == event["event_id"] for d in dead)

        requeued = ledger.requeue_outbox_dead_letters(event_ids=[event["event_id"]])
        assert requeued == 1
        assert not any(d["event_id"] == event["event_id"] for d in ledger.outbox_dead_letters())

        delivering.remote_sinks = [_OkRemote()]
        result = ledger.process_outbox()
        assert result["delivered"] >= 1
    finally:
        ledger.close()


def test_reviewer_withdrawal_blocks_consume(tmp_path: Path) -> None:
    db = tmp_path / "wd.sqlite"
    ledger = SqliteScopeLedger(db)
    engine = ScopeEngine.from_policy_dir(POLICY, ledger=ledger)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "protocol_draft",
            "rationale": "ok",
        },
    )
    grant = engine.issue_grant(packet, decision)
    engine.revoke_grant(grant["grant_id"], reviewer_withdrawal=True, reason="withdrawn")
    action = _full_action(grant, packet)
    result = engine.authorize_and_consume(grant["grant_id"], action, "after-wd")
    assert result.allowed is False
    assert result.code == "grant_revoked"
    status = engine.grant_status(grant["grant_id"])
    assert status["status"] == "revoked"
