"""WS5 — institutional identity binding adversarial tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from scope import ScopeEngine
from scope.decision_verification import (
    DecisionVerificationError,
    verify_decision_for_grant,
)
from scope.institutional_identity import (
    DirectoryIdentityResolver,
    VerifiedInstitutionalReviewer,
)
from scope.scopes import envelope_for_scope
from scope.signing import Ed25519Signer
from scope.trust_manifest import build_authorization_manifest

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"
EX = ROOT / "examples" / "protocol_change_review"


def _approval(engine: ScopeEngine, scope: str = "protocol_draft") -> dict:
    return {
        "type": "approve_narrower_scope",
        "approved_scope": scope,
        "approved_authorization_envelope": envelope_for_scope(scope, engine.policy).to_dict(),
        "rationale": "ok",
    }


def _write_org_rbac(
    policy_dir: Path,
    members: dict[str, list[str]],
    *,
    tenant_id: str = "lab-a",
    delegations: list[dict] | None = None,
) -> None:
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {
            "genomics_lab": {
                "tenant_id": tenant_id,
                "members": {
                    rid: {"roles": roles} for rid, roles in members.items()
                },
            }
        },
        "delegations": delegations or [],
        "role_permissions": {
            role: {"can_submit_decisions": True, "can_vote_in_session": True}
            for role in sorted({r for roles in members.values() for r in roles})
        },
    }
    (policy_dir / "org_rbac.yaml").write_text(yaml.safe_dump(org_rbac), encoding="utf-8")


def _engine(
    tmp_path: Path,
    reviewers: dict[str, tuple[Path, Path, list[str]]],
    *,
    tenant_id: str = "lab-a",
) -> ScopeEngine:
    from tests.manifest_helpers import install_signed_manifest

    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    registry: dict = {"version": "test-registry-v1", "reviewers": {}}
    members: dict[str, list[str]] = {}
    for rid, (key, pub, roles) in reviewers.items():
        signer = Ed25519Signer(key)
        registry["reviewers"][rid] = {
            "public_key_ref": signer.public_key_ref(),
            "public_key_file": str(pub),
            "status": "active",
            "tenant_id": tenant_id,
        }
        members[rid] = roles
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    _write_org_rbac(policy_dir, members, tenant_id=tenant_id)
    manifest_path, _mkey, mpub, _signed = install_signed_manifest(
        policy_dir, tmp_path
    )
    return ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id=tenant_id,
        require_production_deps=False,
        stored_manifest_path=manifest_path,
        manifest_public_key_path=mpub,
        require_manifest_signature=True,
    )


def _sign_decision(engine: ScopeEngine, decision: dict, key: Path) -> dict:
    return engine.sign_decision(decision, Ed25519Signer(key))


def test_verified_institutional_reviewer_frozen_fields():
    reviewer = VerifiedInstitutionalReviewer(
        reviewer_id="r1",
        subject_id="sub-1",
        tenant_id="lab-a",
        active_roles=("protocol_owner",),
        organizational_unit="genomics_lab",
        delegation_ids=(),
        identity_assurance_level="IAL3",
        credential_hash="sha256:" + ("ab" * 32),
        verified_at="2026-01-01T00:00:00Z",
        identity_provider="directory",
    )
    assert reviewer.active_roles == ("protocol_owner",)
    with pytest.raises(Exception):
        reviewer.reviewer_id = "other"  # type: ignore[misc]


def test_valid_key_unauthorized_self_declared_role_rejected(tmp_path, monkeypatch):
    """Key possession alone must not establish an unauthorized self-declared role."""
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, {"r1": (key, pub, ["domain_scientist"])})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
    )
    # Force role claim that directory does not grant.
    decision = dict(decision)
    decision["reviewer"] = dict(decision["reviewer"])
    decision["reviewer"]["role"] = "protocol_owner"
    signed = _sign_decision(engine, decision, key)
    with pytest.raises(DecisionVerificationError, match="not an active institutional role"):
        verify_decision_for_grant(
            signed,
            packet,
            engine.policy,
            identity_resolver=engine.institutional_identity_resolver,
            expected_tenant_id="lab-a",
        )


def test_role_removed_from_directory_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, {"r1": (key, pub, ["protocol_owner"])})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
    )
    signed = _sign_decision(engine, decision, key)

    # Remove role from directory after signing.
    _write_org_rbac(Path(engine.policy.policy_dir), {"r1": ["domain_scientist"]})
    engine = ScopeEngine.from_policy_dir(engine.policy.policy_dir, tenant_id="lab-a", require_production_deps=False, require_manifest_signature=False)

    with pytest.raises(DecisionVerificationError, match="not an active institutional role"):
        verify_decision_for_grant(
            signed,
            packet,
            engine.policy,
            identity_resolver=engine.institutional_identity_resolver,
            expected_tenant_id="lab-a",
        )


def test_expired_delegation_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, {"r1": (key, pub, [])})
    # Grant role only via expired delegation.
    _write_org_rbac(
        Path(engine.policy.policy_dir),
        members={},
        delegations=[
            {
                "delegation_id": "dlg-expired",
                "delegate_reviewer_id": "po1",
                "role": "protocol_owner",
                "granted_to": "r1",
                "valid_until": "2020-01-01T00:00:00Z",
                "granted_by": "principal_investigator",
                "status": "expired",
            }
        ],
    )
    from tests.manifest_helpers import install_signed_manifest

    manifest_path, _mkey, mpub, _signed = install_signed_manifest(
        Path(engine.policy.policy_dir), tmp_path / "redeleg"
    )
    engine = ScopeEngine.from_policy_dir(
        engine.policy.policy_dir,
        tenant_id="lab-a",
        require_production_deps=False,
        stored_manifest_path=manifest_path,
        manifest_public_key_path=mpub,
        require_manifest_signature=True,
    )

    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
    )
    signed = _sign_decision(engine, decision, key)
    signed = dict(signed)
    signed["delegation_id"] = "dlg-expired"
    from scope.hash import attach_hash

    signed = attach_hash(signed, "decision_hash")
    signed["signed_payload_hash"] = signed["decision_hash"]
    signed["decision_signature"] = Ed25519Signer(key).sign(signed, "decision_hash")
    with pytest.raises(
        DecisionVerificationError,
        match="(not an active institutional role|expired|Delegation)",
    ):
        verify_decision_for_grant(
            signed,
            packet,
            engine.policy,
            identity_resolver=engine.institutional_identity_resolver,
            expected_tenant_id="lab-a",
        )


def test_wrong_tenant_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, {"r1": (key, pub, ["protocol_owner"])}, tenant_id="lab-a")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
    )
    signed = _sign_decision(engine, decision, key)
    with pytest.raises(DecisionVerificationError, match="tenant"):
        verify_decision_for_grant(
            signed,
            packet,
            engine.policy,
            identity_resolver=engine.institutional_identity_resolver,
            expected_tenant_id="lab-b",
        )


def test_stale_policy_manifest_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, {"r1": (key, pub, ["protocol_owner"])})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
    )
    signed = _sign_decision(engine, decision, key)
    tampered = dict(signed)
    tampered["authorization_manifest_hash"] = "sha256:" + ("cd" * 32)
    provenance = dict(tampered.get("provenance") or {})
    provenance["authorization_manifest_hash"] = tampered["authorization_manifest_hash"]
    tampered["provenance"] = provenance
    # Re-hash/sign so crypto passes but manifest is stale.
    from scope.hash import attach_hash

    tampered = attach_hash(tampered, "decision_hash")
    tampered["signed_payload_hash"] = tampered["decision_hash"]
    tampered["decision_signature"] = Ed25519Signer(key).sign(tampered, "decision_hash")
    with pytest.raises(DecisionVerificationError, match="policy manifest mismatch"):
        verify_decision_for_grant(
            tampered,
            packet,
            engine.policy,
            identity_resolver=engine.institutional_identity_resolver,
            expected_tenant_id="lab-a",
        )


def test_missing_manifest_hash_fails_in_production(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, {"r1": (key, pub, ["protocol_owner"])})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
    )
    # Sign without going through engine.sign_decision so manifest is absent.
    from scope.hash import attach_hash
    from scope.signing import attach_signature

    prepared = attach_hash(dict(decision), "decision_hash")
    signed = attach_signature(
        prepared,
        Ed25519Signer(key),
        hash_field="decision_hash",
        signature_field="decision_signature",
        reviewer_id="r1",
        key_registry=engine.policy.reviewer_key_registry,
    )
    signed.pop("authorization_manifest_hash", None)
    if "provenance" in signed:
        signed["provenance"] = dict(signed["provenance"])
        signed["provenance"].pop("authorization_manifest_hash", None)
        signed = attach_hash(signed, "decision_hash")
        signed["signed_payload_hash"] = signed["decision_hash"]
        signed["decision_signature"] = Ed25519Signer(key).sign(signed, "decision_hash")
    with pytest.raises(
        DecisionVerificationError, match="authorization_manifest_hash"
    ):
        verify_decision_for_grant(
            signed,
            packet,
            engine.policy,
            identity_resolver=engine.institutional_identity_resolver,
            expected_tenant_id="lab-a",
        )


def test_mismatched_packet_hash_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, {"r1": (key, pub, ["protocol_owner"])})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
    )
    signed = _sign_decision(engine, decision, key)
    tampered = dict(signed)
    tampered["source"] = dict(signed.get("source") or {})
    tampered["source"]["packet_hash"] = "sha256:" + ("ef" * 32)
    from scope.hash import attach_hash

    tampered = attach_hash(tampered, "decision_hash")
    tampered["signed_payload_hash"] = tampered["decision_hash"]
    tampered["decision_signature"] = Ed25519Signer(key).sign(tampered, "decision_hash")
    with pytest.raises(DecisionVerificationError, match="packet_hash"):
        verify_decision_for_grant(
            tampered,
            packet,
            engine.policy,
            identity_resolver=engine.institutional_identity_resolver,
            expected_tenant_id="lab-a",
        )


def test_embedded_unverified_identity_claims_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, {"r1": (key, pub, ["protocol_owner"])})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
    )
    signed = _sign_decision(engine, decision, key)
    forged = dict(signed)
    forged["reviewer"] = dict(signed["reviewer"])
    forged["reviewer"]["reviewer_id"] = "attacker"
    from scope.hash import attach_hash

    forged = attach_hash(forged, "decision_hash")
    forged["signed_payload_hash"] = forged["decision_hash"]
    # Still signed with r1's key — key binding / identity mismatch must fail.
    forged["decision_signature"] = Ed25519Signer(key).sign(forged, "decision_hash")
    with pytest.raises(DecisionVerificationError):
        verify_decision_for_grant(
            forged,
            packet,
            engine.policy,
            identity_resolver=engine.institutional_identity_resolver,
            expected_tenant_id="lab-a",
        )


def test_directory_resolver_returns_institutional_reviewer(tmp_path):
    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    _write_org_rbac(policy_dir, {"po1": ["protocol_owner"]}, tenant_id="lab-a")
    resolver = DirectoryIdentityResolver(policy_dir, default_tenant_id="lab-a")
    verified = resolver.resolve(reviewer_id="po1", claimed_role="protocol_owner")
    assert isinstance(verified, VerifiedInstitutionalReviewer)
    assert "protocol_owner" in verified.active_roles
    assert verified.tenant_id == "lab-a"
    assert verified.identity_assurance_level == "IAL3"
    assert verified.identity_provider == "directory"


def test_happy_path_records_institutional_reviewer(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, {"r1": (key, pub, ["protocol_owner"])})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
    )
    signed = _sign_decision(engine, decision, key)
    verified = verify_decision_for_grant(
        signed,
        packet,
        engine.policy,
        identity_resolver=engine.institutional_identity_resolver,
        expected_tenant_id="lab-a",
    )
    assert verified.verified_institutional_reviewer is not None
    assert verified.verified_institutional_reviewer.reviewer_id == "r1"
    assert "protocol_owner" in verified.verified_roles
    assert verified.verified_policy_manifest_hash == build_authorization_manifest(
        engine.policy.policy_dir
    )["manifest_hash"]
