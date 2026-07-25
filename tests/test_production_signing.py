"""Tests for production signing semantics (SCOPE-1)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from scope import ScopeEngine
from scope.errors import GrantValidationError, ScopeValidationError
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger
from tests.grant_hardening_helpers import institutional_approval
from tests.independence_helpers import independence_reviewer

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"


def _approval_input(engine: ScopeEngine, scope: str = "protocol_draft") -> dict:
    return institutional_approval(engine, scope)


def _reviewer(reviewer_id: str, role: str = "protocol_owner") -> dict:
    return independence_reviewer(reviewer_id, role)


def _write_org_rbac(policy_dir: Path, reviewer_id: str) -> None:
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {
            "genomics_lab": {
                "tenant_id": "lab-a",
                "members": {reviewer_id: {"roles": ["protocol_owner"]}},
            }
        },
        "delegations": [],
        "role_permissions": {
            "protocol_owner": {
                "can_submit_decisions": True,
                "can_vote_in_session": True,
            }
        },
    }
    (policy_dir / "org_rbac.yaml").write_text(yaml.safe_dump(org_rbac), encoding="utf-8")


def _prod_engine(
    tmp_path: Path,
    *,
    policy_dir: Path | None = None,
    issuer_key: Path | None = None,
) -> ScopeEngine:
    """Production-mode engine with signed manifest + relaxed production deps."""
    from tests.manifest_helpers import install_signed_manifest

    path = policy_dir or (tmp_path / "policy")
    if policy_dir is None:
        shutil.copytree(POLICY, path)
    manifest_path, _mkey, mpub, _signed = install_signed_manifest(path, tmp_path)
    kwargs: dict = {
        "require_production_deps": False,
        "require_manifest_signature": True,
        "stored_manifest_path": manifest_path,
        "manifest_public_key_path": mpub,
        "tenant_id": "lab-a",
        "ledger": SqliteScopeLedger(tmp_path / "prod-ledger.sqlite", tenant_id="lab-a"),
    }
    if issuer_key is not None:
        kwargs["issuer_verifier"] = Ed25519Signer(issuer_key)
    return ScopeEngine.from_policy_dir(path, **kwargs)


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
                "tenant_id": "lab-a",
            }
        },
    }
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    _write_org_rbac(policy_dir, reviewer_id)
    return _prod_engine(tmp_path, policy_dir=policy_dir, issuer_key=key)


def test_unsigned_decision_ok_in_production_mode(monkeypatch, tmp_path):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    engine = _prod_engine(tmp_path)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet,
        _reviewer("r1"),
        _approval_input(engine),
    )
    assert decision.get("signature_required") is True
    assert "decision_signature" not in decision


def test_unsigned_decision_cannot_issue_grant_in_production(monkeypatch, tmp_path):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    engine = _prod_engine(tmp_path)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet,
        _reviewer("r1"),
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
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet,
        _reviewer("r1"),
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    grant = engine.issue_grant(packet, signed, issuer_signer=Ed25519Signer(issuer_key))
    assert grant["grant_id"].startswith("SCOPE-GRANT-")
    assert grant.get("grant_signature")


def test_decision_validate_require_signature(monkeypatch, tmp_path):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    engine = _prod_engine(tmp_path)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet,
        _reviewer("r1"),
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
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet,
        _reviewer("r1"),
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
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    session = engine.create_review_session(
        packet, quorum_policy={"mode": "require_any", "required_roles": ["protocol_owner"]}
    )
    decision = engine.submit_session_decision(
        session,
        packet,
        _reviewer("r1"),
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    session.votes.clear()
    session.add_vote(signed)
    grant = engine.issue_grant_from_session(
        session, packet, [signed], issuer_signer=Ed25519Signer(issuer_key)
    )
    assert grant.get("contributing_signatures")
