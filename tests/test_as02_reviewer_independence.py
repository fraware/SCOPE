"""SCOPE-AS-02: reviewer independence enforcement and negative tests."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import jsonschema
import pytest
import yaml

from scope import ScopeEngine
from scope.decisions import DecisionEngine
from scope.errors import DecisionValidationError, RoleValidationError
from scope.hash import attach_hash
from scope.packet_finalizer import thaw_packet
from scope.policy import PolicyStore
from scope.reviewer_independence import (
    INDEPENDENCE_SCHEMA_VERSION,
    attach_independence_to_reviewer,
    enforce_independence_for_signing,
    enforce_independence_for_verification,
    validate_independence_block,
)
from scope.scopes import envelope_for_scope
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"
FIXTURES = ROOT / "tests" / "fixtures" / "independence"
SCHEMA = json.loads((ROOT / "schemas" / "scope_decision.schema.json").read_text(encoding="utf-8"))


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _approval_input(policy: PolicyStore, scope: str = "protocol_draft") -> dict:
    return {
        "type": "approve_narrower_scope",
        "approved_scope": scope,
        "approved_authorization_envelope": envelope_for_scope(scope, policy).to_dict(),
        "rationale": "ok",
    }


def _write_org_rbac(policy_dir: Path, members: dict[str, list[str]]) -> None:
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {
            "genomics_lab": {
                "tenant_id": "lab-a",
                "members": {rid: {"roles": roles} for rid, roles in members.items()},
            }
        },
        "delegations": [],
        "role_permissions": {
            role: {"can_submit_decisions": True, "can_vote_in_session": True}
            for role in sorted({r for roles in members.values() for r in roles})
        },
    }
    (policy_dir / "org_rbac.yaml").write_text(yaml.safe_dump(org_rbac), encoding="utf-8")


def _engine_with_registry(
    tmp_path: Path,
    reviewer_id: str,
    key: Path,
    pub: Path,
    *,
    roles: list[str] | None = None,
) -> ScopeEngine:
    policy_dir = tmp_path / "policy"
    if policy_dir.exists():
        shutil.rmtree(policy_dir)
    shutil.copytree(POLICY, policy_dir)
    signer = Ed25519Signer(key)
    registry = {
        "version": "test-registry-v1",
        "reviewers": {
            reviewer_id: {
                "public_key_ref": signer.public_key_ref(),
                "public_key_file": str(pub),
                "status": "active",
                "identity_assurance_floor": "IAL3",
                "tenant_id": "lab-a",
            }
        },
    }
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    _write_org_rbac(policy_dir, {reviewer_id: roles or ["protocol_owner"]})
    return ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id="lab-a",
        ledger=SqliteScopeLedger(tmp_path / "ledger.sqlite", tenant_id="lab-a"),
        issuer_verifier=Ed25519Signer(key),
        require_production_deps=False,
    )


def _base_packet(monkeypatch: pytest.MonkeyPatch | None = None) -> dict:
    if monkeypatch is not None:
        monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    else:
        import os

        os.environ.pop("SCOPE_PRODUCTION_MODE", None)
    engine = ScopeEngine.from_policy_dir(POLICY)
    return thaw_packet(
        engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    )


def test_schema_valid_decision_with_independence() -> None:
    jsonschema.validate(instance=_load("valid_decision.json"), schema=SCHEMA)


def test_schema_rejects_independence_without_conflict_declaration() -> None:
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(
            instance=_load("invalid_decision_missing_conflict_declaration.json"),
            schema=SCHEMA,
        )


def test_blinded_with_saw_recommendations_fails() -> None:
    reviewer = _load("invalid_blinded_saw_recommendations.json")
    with pytest.raises(DecisionValidationError, match="blinded"):
        attach_independence_to_reviewer(reviewer, enforce=True)


def test_policy_requires_blinded_implies_saw_false() -> None:
    block = dict(_load("valid_reviewer.json")["independence"])
    block["blinding_condition"] = "unblinded"
    block["saw_model_recommendations"] = False
    with pytest.raises(DecisionValidationError, match="blinded"):
        validate_independence_block(
            block,
            reviewer_role="protocol_owner",
            policy_requires_blinded=True,
        )


def test_unknown_relationships_allowed_and_recorded() -> None:
    reviewer = _load("valid_reviewer.json")
    reviewer["independence"]["relationship_to_evidence_producer"] = "unknown"
    reviewer["independence"]["relationship_to_action_owner"] = "unknown"
    out = attach_independence_to_reviewer(reviewer, enforce=True)
    assert out["independence"]["relationship_to_evidence_producer"] == "unknown"
    assert out["independence"]["relationship_to_action_owner"] == "unknown"
    assert out["conflict_declared"] is False


def test_wrong_reviewer_role_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    policy = PolicyStore(POLICY)
    decisions = DecisionEngine(policy)
    packet = _base_packet(monkeypatch)
    wrong = _load("invalid_wrong_role.json")
    with pytest.raises(RoleValidationError, match="not authorized|required_review_roles"):
        decisions.submit(packet, wrong, _approval_input(policy))


def test_conflict_missing_on_production_path(monkeypatch: pytest.MonkeyPatch) -> None:
    packet = _base_packet(monkeypatch)
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "1")
    policy = PolicyStore(POLICY)
    decisions = DecisionEngine(policy)
    incomplete = _load("invalid_missing_conflict.json")
    with pytest.raises(DecisionValidationError, match="conflict_declaration|independence"):
        decisions.submit(packet, incomplete, _approval_input(policy))


def test_execution_adjacent_mode_requires_conflict_without_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    packet = _base_packet(monkeypatch)
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    policy = PolicyStore(POLICY)
    decisions = DecisionEngine(policy)
    packet["review_mode"] = "execution_adjacent_approval"
    incomplete = _load("invalid_missing_conflict.json")
    with pytest.raises(DecisionValidationError, match="conflict_declaration|independence"):
        decisions.submit(packet, incomplete, _approval_input(policy))


def test_independence_inside_signed_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    key = tmp_path / "rev.key"
    pub = tmp_path / "rev.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine_with_registry(tmp_path, "pilot_po", key, pub)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    reviewer = _load("valid_reviewer.json")
    reviewer["reviewer_id"] = "pilot_po"
    decision = engine.submit_decision(
        packet, reviewer, _approval_input(engine.policy)
    )
    assert "independence" in decision["reviewer"]
    assert (
        decision["reviewer"]["independence"]["independence_schema_version"]
        == INDEPENDENCE_SCHEMA_VERSION
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    assert "independence" in signed["reviewer"]
    assert signed["reviewer"]["independence"]["conflict_declaration"]["declared"] is False
    assert signed["decision_hash"].startswith("sha256:")
    assert signed["signed_payload_hash"] == signed["decision_hash"]


def test_production_signing_refuses_missing_independence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "1")
    decision = {
        "decision_id": "SCOPE-DEC-X",
        "packet_id": "SCOPE-PKT-X",
        "decided_at": "2026-07-24T20:00:00Z",
        "reviewer": {
            "reviewer_id": "pilot_po",
            "role": "protocol_owner",
            "conflict_declared": False,
        },
        "decision": {"type": "reject", "rationale": "no"},
        "provenance": {"identity_assurance_level": "IAL3"},
    }
    decision = attach_hash(decision, "decision_hash")
    with pytest.raises(DecisionValidationError, match="independence|conflict"):
        enforce_independence_for_signing(decision)


def test_verification_rejects_missing_conflict_on_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "1")
    decision = dict(_load("valid_decision.json"))
    decision["reviewer"] = {
        "reviewer_id": "reviewer_po_001",
        "role": "protocol_owner",
        "conflict_declared": False,
    }
    packet = {
        "packet_id": "SCOPE-PKT-AS02",
        "review_request": {"required_review_roles": ["protocol_owner"]},
        "packet_hash": "sha256:" + ("ab" * 32),
    }
    with pytest.raises(DecisionValidationError, match="independence|Conflict"):
        enforce_independence_for_verification(decision, packet, verified_ial="IAL3")


def test_ial_consistency_with_provenance() -> None:
    block = dict(_load("valid_reviewer.json")["independence"])
    block["identity_assurance_level"] = "IAL3"
    with pytest.raises(DecisionValidationError, match="inconsistent"):
        validate_independence_block(
            block,
            reviewer_role="protocol_owner",
            provenance_ial="IAL2",
        )


def test_legacy_conflict_declared_readable_without_enforcement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    packet = _base_packet(monkeypatch)
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    policy = PolicyStore(POLICY)
    decisions = DecisionEngine(policy)
    legacy = _load("invalid_missing_conflict.json")
    decision = decisions.submit(packet, legacy, _approval_input(policy))
    assert decision["reviewer"]["conflict_declared"] is False
    assert "independence" not in decision["reviewer"]
