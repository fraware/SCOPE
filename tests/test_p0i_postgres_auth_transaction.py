"""P0-I: PostgreSQL persist_auth_transaction parity.

Live DB tests skip cleanly when SCOPE_LEDGER_DATABASE_URL / SCOPE_POSTGRES_URL
is unset, unless the institutional CI profile requires live Postgres.
Schema presence is always asserted (no live certification claim).
"""

from __future__ import annotations

import pytest

from scope.config import ledger_database_url, live_postgres_required
from scope.hash import attach_hash
from scope.postgres_ledger import SCHEMA_SQL, PostgresScopeLedger


def test_postgres_schema_declares_auth_artifacts() -> None:
    assert "CREATE TABLE IF NOT EXISTS auth_artifacts" in SCHEMA_SQL
    assert "scope_auth_artifacts_tenant_isolation" in SCHEMA_SQL
    assert "FORCE ROW LEVEL SECURITY" in SCHEMA_SQL


def _decision(did: str = "SCOPE-DEC-PG-1") -> dict:
    return attach_hash(
        {
            "decision_id": did,
            "packet_id": "pkt-1",
            "decision": {"type": "approve", "approved_scope": "protocol_draft"},
        },
        "decision_hash",
    )


def _grant(gid: str = "SCOPE-GRANT-PG-1") -> dict:
    return attach_hash(
        {
            "grant_id": gid,
            "source": {"packet_id": "pkt-1", "decision_id": "SCOPE-DEC-PG-1"},
            "authorization": {
                "approved_scope": "protocol_draft",
                "allowed_tools": ["protocol_editor.draft_change"],
                "blocked_tools": [],
            },
        },
        "grant_hash",
    )


def _connect_or_skip() -> PostgresScopeLedger:
    dsn = ledger_database_url()
    if not dsn:
        if live_postgres_required():
            pytest.fail(
                "Institutional profile requires SCOPE_LEDGER_DATABASE_URL "
                "or SCOPE_POSTGRES_URL"
            )
        pytest.skip("Live Postgres not configured (SCOPE_LEDGER_DATABASE_URL unset)")
    try:
        return PostgresScopeLedger(dsn, tenant_id="p0i-test")
    except Exception as exc:  # pragma: no cover - environment dependent
        if live_postgres_required():
            pytest.fail(f"Postgres required but unavailable: {exc}")
        pytest.skip(f"Postgres unavailable: {exc}")


@pytest.mark.live_postgres
def test_postgres_persist_auth_transaction_atomic_commit() -> None:
    ledger = _connect_or_skip()
    try:
        event = ledger.persist_auth_transaction(decision=_decision(), grant=_grant())
        assert event["event_type"] == "grant_issued"
        assert event["delivery_state"] == "pending"
        assert ledger.load_auth_artifact("SCOPE-GRANT-PG-1", artifact_type="grant") is not None
        assert ledger.load_auth_artifact("SCOPE-DEC-PG-1", artifact_type="decision") is not None
    finally:
        ledger.close()


@pytest.mark.live_postgres
def test_postgres_persist_auth_transaction_rollback_on_failure(monkeypatch) -> None:
    ledger = _connect_or_skip()
    import scope.postgres_ledger as mod

    real_attach = mod.attach_hash

    def flaky(data, field_name):
        if field_name == "event_hash":
            raise RuntimeError("injected failure before commit")
        return real_attach(data, field_name)

    monkeypatch.setattr(mod, "attach_hash", flaky)
    try:
        with pytest.raises(RuntimeError, match="injected failure"):
            ledger.persist_auth_transaction(
                decision=_decision("SCOPE-DEC-PG-FAIL"),
                grant=_grant("SCOPE-GRANT-PG-FAIL"),
            )
        assert ledger.load_auth_artifact("SCOPE-GRANT-PG-FAIL") is None
        assert ledger.load_auth_artifact("SCOPE-DEC-PG-FAIL") is None
    finally:
        ledger.close()
