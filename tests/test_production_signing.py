"""Tests for production signing semantics (SCOPE-1)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from scope import ScopeEngine
from scope.errors import GrantValidationError, ScopeValidationError
from scope.scopes import envelope_for_scope
from scope.signing import Ed25519Signer

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"


def _approval_input(engine: ScopeEngine, scope: str = "protocol_draft") -> dict:
    return {
        "type": "approve_narrower_scope",
        "approved_scope": scope,
        "approved_authorization_envelope": envelope_for_scope(scope, engine.policy).to_dict(),
        "rationale": "ok",
    }


def _engine_with_registry(tmp_path: Path, reviewer_id: str, key: Path, pub: Path) -> ScopeEngine:
    policy_dir = tmp_path / "policy"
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
            }
        },
    }
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    return ScopeEngine.from_policy_dir(policy_dir)


def test_unsigned_decision_ok_in_production_mode(monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval_input(engine),
    )
    assert decision.get("signature_required") is True
    assert "decision_signature" not in decision


def test_unsigned_decision_cannot_issue_grant_in_production(monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval_input(engine),
    )
    with pytest.raises(GrantValidationError, match="signed decision"):
        engine.issue_grant(packet, decision)


def test_signed_decision_can_issue_grant_in_production(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_registry(tmp_path, "r1", key, pub)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    grant = engine.issue_grant(packet, signed, issuer_signer=Ed25519Signer(issuer_key))
    assert grant["grant_id"].startswith("SCOPE-GRANT-")
    assert grant.get("grant_signature")


def test_decision_validate_require_signature(monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval_input(engine),
    )
    with pytest.raises(ScopeValidationError):
        engine.validate_decision(decision, require_signature=True)


def test_readme_signing_sequence(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_registry(tmp_path, "r1", key, pub)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    grant = engine.issue_grant(packet, signed, issuer_signer=Ed25519Signer(issuer_key))
    assert grant["grant_signature"]


def test_session_grant_includes_contributing_signatures_in_production(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_registry(tmp_path, "r1", key, pub)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    session = engine.create_review_session(
        packet, quorum_policy={"mode": "require_any", "required_roles": ["protocol_owner"]}
    )
    decision = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    session.votes.clear()
    session.add_vote(signed)
    grant = engine.issue_grant_from_session(
        session, packet, [signed], issuer_signer=Ed25519Signer(issuer_key)
    )
    assert grant.get("contributing_signatures")
