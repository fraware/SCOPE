"""Tests for transactional SQLite ledger and decision verification helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from scope import ScopeEngine
from scope.decision_verification import require_verified_decision
from scope.errors import GrantValidationError
from scope.sqlite_ledger import SqliteScopeLedger

ROOT = Path(__file__).resolve().parent.parent


def test_sqlite_ledger_atomic_append_and_idempotency(tmp_path: Path) -> None:
    db = tmp_path / "ledger.sqlite"
    ledger = SqliteScopeLedger(db, tenant_id="tenant-a")
    e1 = ledger.append("grant_issued", grant_id="g1", idempotency_key="k1")
    e2 = ledger.append("grant_issued", grant_id="g1", idempotency_key="k1")
    assert e1["event_id"] == e2["event_id"]
    assert len(ledger.events()) == 1
    ledger.append("grant_used", grant_id="g1", idempotency_key="k2")
    assert len(ledger.events()) == 2
    assert ledger.last_hash.startswith("sha256:")
    ledger.close()


def test_sqlite_tenant_partition(tmp_path: Path) -> None:
    db = tmp_path / "ledger.sqlite"
    a = SqliteScopeLedger(db, tenant_id="a")
    b = SqliteScopeLedger(db, tenant_id="b")
    a.append("decision_submitted", decision_id="d1")
    b.append("decision_submitted", decision_id="d2")
    assert len(a.events()) == 1
    assert len(b.events()) == 1
    assert a.events()[0]["decision_id"] == "d1"
    a.close()
    b.close()


def test_require_verified_decision_rejects_dict() -> None:
    with pytest.raises(GrantValidationError, match="VerifiedDecision"):
        require_verified_decision({"decision_signature": "fake"})


def test_engine_sqlite_backend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCOPE_LEDGER_BACKEND", "sqlite")
    db = tmp_path / "eng.sqlite"
    engine = ScopeEngine.from_policy_dir(ROOT / "policy", ledger_path=db, tenant_id="t1")
    assert isinstance(engine.ledger, SqliteScopeLedger)
    engine.ledger.append("rest_api_audit", metadata={"path": "/v0/health"})
    assert len(engine.ledger.events()) == 1
