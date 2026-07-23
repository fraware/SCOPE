"""WS7 — runtime capability enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest

from scope import ScopeEngine
from scope.errors import ScopeValidationError
from scope.grant_runtime import AuthorizationResult, RuntimeActionContext
from scope.sqlite_ledger import SqliteScopeLedger

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"
EX = ROOT / "examples" / "protocol_change_review"


def _issue_persisted_grant(tmp_path: Path) -> tuple[ScopeEngine, dict, RuntimeActionContext]:
    db = tmp_path / "runtime.sqlite"
    ledger = SqliteScopeLedger(db, tenant_id="lab-a")
    engine = ScopeEngine.from_policy_dir(POLICY, ledger=ledger, tenant_id="lab-a")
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
    # issue_grant already persists the grant artifact on transactional ledgers.
    env = grant["authorization"]["authorization_envelope"]
    action = RuntimeActionContext(
        requested_tool=env["allowed_tools"][0],
        family=env["family"],
        operation=env["operation"],
        target=dict(env.get("target") or {}),
        environment=dict(env.get("environment") or {}),
        responsibility_level=env.get("responsibility_ceiling"),
        item_count=1,
        protocol_version=packet["scientific_context"].get("protocol_version"),
        evidence_state=packet["scientific_context"].get("evidence_state"),
    )
    return engine, grant, action


def test_authorize_and_consume_success_and_preflight(tmp_path: Path) -> None:
    engine, grant, action = _issue_persisted_grant(tmp_path)
    pre = engine.preflight_authorize(grant["grant_id"], action)
    assert isinstance(pre, AuthorizationResult)
    assert pre.allowed is True
    assert pre.consumed is False
    assert engine.ledger.grant_use_count(grant["grant_id"]) == 0

    result = engine.authorize_and_consume(grant["grant_id"], action, "idem-1")
    assert result.allowed is True
    assert result.consumed is True
    assert result.idempotent_replay is False
    assert engine.ledger.grant_use_count(grant["grant_id"]) == 1


def test_authorize_and_consume_idempotency(tmp_path: Path) -> None:
    engine, grant, action = _issue_persisted_grant(tmp_path)
    first = engine.authorize_and_consume(grant["grant_id"], action, "same-key")
    second = engine.authorize_and_consume(grant["grant_id"], action, "same-key")
    assert first.allowed and second.allowed
    assert second.idempotent_replay is True
    assert first.event_id == second.event_id
    assert engine.ledger.grant_use_count(grant["grant_id"]) == 1


def test_insufficient_runtime_context_when_bound_dimension_omitted(tmp_path: Path) -> None:
    engine, grant, action = _issue_persisted_grant(tmp_path)
    incomplete = RuntimeActionContext(
        requested_tool=action.requested_tool,
        family=action.family,
        operation=action.operation,
        # omit environment / target / responsibility
    )
    result = engine.preflight_authorize(grant["grant_id"], incomplete)
    assert result.allowed is False
    assert result.code == "insufficient_runtime_context"


def test_operation_not_covered(tmp_path: Path) -> None:
    engine, grant, action = _issue_persisted_grant(tmp_path)
    wider = RuntimeActionContext(
        requested_tool=action.requested_tool,
        family=action.family,
        operation="update_active",
        target=dict(action.target),
        environment=dict(action.environment),
        responsibility_level=action.responsibility_level,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
    )
    result = engine.preflight_authorize(grant["grant_id"], wider)
    assert result.allowed is False
    assert result.code == "operation_not_covered"


def test_production_constructor_requires_explicit_deps(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    with pytest.raises(ScopeValidationError, match="issuer_verifier"):
        ScopeEngine.from_policy_dir(
            POLICY,
            ledger_path=tmp_path / "prod.jsonl",
            require_production_deps=True,
            require_manifest_signature=False,
        )


def test_check_grant_detailed_still_works_legacy(tmp_path: Path) -> None:
    engine, grant, action = _issue_persisted_grant(tmp_path)
    # Legacy incomplete context still authorized via deprecated wrapper.
    ctx = {
        "protocol_version": action.protocol_version,
        "evidence_state": action.evidence_state,
    }
    result = engine.check_grant_detailed(grant, action.requested_tool, ctx)
    assert result["allowed"] is True
