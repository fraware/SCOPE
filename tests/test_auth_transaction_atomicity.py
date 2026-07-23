"""Failure-injection tests for atomic auth transactions (P0-I)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from scope.hash import attach_hash
from scope.sqlite_ledger import SqliteScopeLedger


def _decision(did: str = "SCOPE-DEC-1") -> dict:
    return attach_hash(
        {
            "decision_id": did,
            "packet_id": "pkt-1",
            "decision": {"type": "approve", "approved_scope": "protocol_draft"},
        },
        "decision_hash",
    )


def _grant(gid: str = "SCOPE-GRANT-1") -> dict:
    return attach_hash(
        {
            "grant_id": gid,
            "source": {"packet_id": "pkt-1", "decision_id": "SCOPE-DEC-1"},
            "authorization": {
                "approved_scope": "protocol_draft",
                "allowed_tools": ["protocol_editor.draft_change"],
                "blocked_tools": [],
            },
        },
        "grant_hash",
    )


def test_persist_auth_transaction_atomic_commit(tmp_path: Path) -> None:
    db = tmp_path / "ledger.sqlite"
    ledger = SqliteScopeLedger(db)
    event = ledger.persist_auth_transaction(decision=_decision(), grant=_grant())
    assert event["event_type"] == "grant_issued"
    assert event["delivery_state"] == "pending"
    assert ledger.load_auth_artifact("SCOPE-GRANT-1", artifact_type="grant") is not None
    assert ledger.load_auth_artifact("SCOPE-DEC-1", artifact_type="decision") is not None
    outbox = ledger._conn.execute("SELECT COUNT(*) AS c FROM outbox").fetchone()["c"]
    assert outbox == 1


def test_persist_auth_transaction_rollback_on_failure(tmp_path: Path, monkeypatch) -> None:
    db = tmp_path / "ledger.sqlite"
    ledger = SqliteScopeLedger(db)

    import scope.sqlite_ledger as mod

    real_attach = mod.attach_hash
    calls = {"n": 0}

    def flaky(data, field_name):
        calls["n"] += 1
        if calls["n"] >= 1 and field_name == "event_hash":
            raise RuntimeError("injected failure before commit")
        return real_attach(data, field_name)

    monkeypatch.setattr(mod, "attach_hash", flaky)
    with pytest.raises(RuntimeError, match="injected failure"):
        ledger.persist_auth_transaction(decision=_decision(), grant=_grant())

    # No partial grant state after rollback
    assert ledger.load_auth_artifact("SCOPE-GRANT-1") is None
    assert ledger.load_auth_artifact("SCOPE-DEC-1") is None
    count = ledger._conn.execute("SELECT COUNT(*) AS c FROM ledger_events").fetchone()["c"]
    assert count == 0
    outbox = ledger._conn.execute("SELECT COUNT(*) AS c FROM outbox").fetchone()["c"]
    assert outbox == 0
