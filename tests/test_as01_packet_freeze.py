"""SCOPE-AS-01: packet freeze, content_revision, action_chain_id negative tests."""

from __future__ import annotations

import json
import shutil
import uuid
from pathlib import Path

import pytest
import yaml

from scope import ScopeEngine
from scope.errors import GrantValidationError, PacketValidationError
from scope.grant_finalizer import thaw_grant
from scope.hash import attach_hash, verify_hash
from scope.ids import new_action_chain_id
from scope.packet_finalizer import (
    PACKET_FREEZE_PROFILE,
    FinalizedPacket,
    finalize_packet,
    is_frozen_packet,
    is_legacy_packet,
    thaw_packet,
    verify_artifact_digests,
)
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger
from tests.grant_hardening_helpers import institutional_approval
from tests.independence_helpers import independence_reviewer

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"
VSA = ROOT / "adapters" / "vsa" / "examples" / "scientific_report_example.json"


def _approval_input(engine: ScopeEngine, scope: str = "protocol_draft") -> dict:
    return institutional_approval(engine, scope)


def _rev(reviewer_id: str = "r1", role: str = "protocol_owner") -> dict:
    return independence_reviewer(reviewer_id, role)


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
    _write_org_rbac(policy_dir, {reviewer_id: ["protocol_owner"]})
    return ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id="lab-a",
        ledger=SqliteScopeLedger(tmp_path / "ledger.sqlite", tenant_id="lab-a"),
        issuer_verifier=Ed25519Signer(key),
        require_production_deps=False,
    )


def test_create_packet_returns_frozen_with_chain_and_revision() -> None:
    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    assert isinstance(packet, FinalizedPacket)
    assert packet.frozen
    assert packet["packet_freeze_profile"] == PACKET_FREEZE_PROFILE
    assert packet["content_revision"] == 1
    assert uuid.UUID(str(packet["action_chain_id"])).version == 4
    assert packet["packet_hash"].startswith("sha256:")
    assert "artifact_digests" in packet
    assert verify_hash(thaw_packet(packet), "packet_hash")
    with pytest.raises(TypeError, match="immutable"):
        packet["packet_id"] = "SCOPE-PKT-TAMPERED"


def test_mutate_after_finalize_rejected() -> None:
    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    with pytest.raises(TypeError, match="immutable"):
        packet["review_artifacts"] = {}
    nested = packet["review_request"]
    with pytest.raises(TypeError, match="immutable"):
        nested["requested_action"] = "evil"


def test_revise_packet_stable_id_monotonic_revision() -> None:
    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    prior = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    revised = engine.revise_packet(prior, vsa_report=VSA)
    assert revised["packet_id"] == prior["packet_id"]
    assert revised["action_chain_id"] == prior["action_chain_id"]
    assert revised["content_revision"] == 2
    assert revised["supersedes_packet_hash"] == prior["packet_hash"]
    assert revised["packet_hash"] != prior["packet_hash"]
    assert revised["source"]["vsa_evidence_bundle_hash"].startswith("sha256:")
    # Prior remains frozen and unchanged.
    with pytest.raises(TypeError, match="immutable"):
        prior["content_revision"] = 99
    assert prior["content_revision"] == 1


def test_evidence_substitution_same_claimed_hash_rejected() -> None:
    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    packet = engine.create_packet(
        EX / "akta_record.json", EX / "review_trigger.json", vsa_report=VSA
    )
    body = thaw_packet(packet)
    # Alter VSA bytes but keep claimed packet_hash and artifact_digests.
    artifacts = dict(body["review_artifacts"])
    vsa = dict(artifacts["vsa_report"])
    vsa["report_id"] = "VSA-SUBSTITUTED"
    artifacts["vsa_report"] = vsa
    body["review_artifacts"] = artifacts
    assert body["packet_hash"] == packet["packet_hash"]
    with pytest.raises(PacketValidationError, match="packet_hash|artifact_digests|substitution"):
        verify_artifact_digests(body)
    # Even if digests are left stale and hash is left claimed, integrity fails.
    with pytest.raises(PacketValidationError):
        from scope.packet_finalizer import verify_packet_integrity

        verify_packet_integrity(body)


def test_grant_against_non_frozen_packet_rejected(tmp_path: Path) -> None:
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine_with_registry(tmp_path, "r1", key, pub)
    frozen = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    legacy = thaw_packet(frozen)
    legacy.pop("packet_freeze_profile", None)
    legacy.pop("content_revision", None)
    legacy.pop("artifact_digests", None)
    legacy.pop("action_chain_id", None)
    legacy = attach_hash(legacy, "packet_hash")
    assert is_legacy_packet(legacy)
    assert not is_frozen_packet(legacy)

    decision = engine.submit_decision(
        frozen,
        _rev(),
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    from scope.decision_verification import make_dev_verified_decision

    verified = make_dev_verified_decision(
        dict(signed), packet_hash=str(legacy.get("packet_hash") or "")
    )
    with pytest.raises(GrantValidationError, match="freeze-profile|frozen"):
        engine._grant_engine.issue(legacy, verified)


def test_grant_against_hash_mismatched_packet_rejected(tmp_path: Path) -> None:
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine_with_registry(tmp_path, "r1", key, pub)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        _rev(),
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    from scope.decision_verification import make_dev_verified_decision
    from scope.packet_finalizer import freeze_packet

    tampered = thaw_packet(packet)
    tampered["packet_hash"] = "sha256:" + ("ab" * 32)
    fake_frozen = freeze_packet(tampered)
    verified = make_dev_verified_decision(
        dict(signed), packet_hash=str(fake_frozen.get("packet_hash") or "")
    )
    with pytest.raises(GrantValidationError, match="freeze-profile|packet_hash|frozen"):
        engine._grant_engine.issue(fake_frozen, verified)


def test_missing_action_chain_id_on_production_path_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    body = thaw_packet(packet)
    body.pop("action_chain_id", None)
    body.pop("packet_hash", None)
    with pytest.raises(PacketValidationError, match="action_chain_id"):
        finalize_packet(body)

    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "1")
    from scientific_authorization_contracts.grant import validate_source_block
    from scope.grant_finalizer import assemble_all_fields, GrantDraft

    source = {
        "akta_record_id": "r",
        "review_trigger_id": "t",
        "packet_id": "p",
        "decision_id": "d",
        "akta_record_hash": "sha256:" + ("a1" * 32),
        "review_trigger_hash": "sha256:" + ("b2" * 32),
        "packet_hash": "sha256:" + ("c3" * 32),
        "decision_hash": "sha256:" + ("d4" * 32),
    }
    errors = validate_source_block(source, require_action_chain_id=True)
    assert any("action_chain_id" in e for e in errors)

    # Production assemble rejects missing action_chain_id on source.
    body = {
        "grant_id": "SCOPE-GRANT-TEST",
        "grant_version": "2.2.0",
        "created_at": "2026-07-24T00:00:00Z",
        "source": source,
        "authorization": {
            "authorization_envelope": {
                "schema_version": "scientific-authorization-envelope-v2",
                "family": "protocol",
                "operation": "draft",
                "allowed_tools": ["protocol_editor.draft_change"],
                "blocked_tools": [],
                "constraints": {},
                "cardinality": {"mode": "single"},
                "expiration": {},
                "environment": {},
                "target": {},
            },
            "allowed_tools": ["protocol_editor.draft_change"],
            "blocked_tools": [],
        },
        "constraints": {},
        "expiration": {},
        "provenance": {
            "scope_policy_hash": "sha256:" + ("e5" * 32),
            "signing_assurance_level": "SAL0",
            "identity_assurance_level": "IAL0",
        },
        "issuer": {"issuer_identity": "test"},
    }
    with pytest.raises(GrantValidationError, match="action_chain_id"):
        assemble_all_fields(GrantDraft(body=body))


def test_legacy_packet_still_validates_read_only() -> None:
    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    legacy_path = ROOT / "examples" / "institutional_pilot" / "scope_packet.json"
    legacy = json.loads(legacy_path.read_text(encoding="utf-8"))
    assert is_legacy_packet(legacy)
    # Read-only validation must not require freeze fields.
    engine.validate_packet(legacy)


def test_grant_source_includes_action_chain_and_vsa(tmp_path: Path) -> None:
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    engine = _engine_with_registry(tmp_path, "r1", key, pub)
    chain = new_action_chain_id()
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        vsa_report=VSA,
        action_chain_id=chain,
        review_mode="bounded_execution_grant",
    )
    assert packet["action_chain_id"] == chain
    decision = engine.submit_decision(
        packet,
        _rev(),
        _approval_input(engine),
    )
    assert decision["action_chain_id"] == chain
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    grant = engine.issue_grant(packet, signed, issuer_signer=Ed25519Signer(issuer_key))
    body = thaw_grant(grant)
    assert body["source"]["action_chain_id"] == chain
    assert body["source"]["vsa_evidence_bundle_hash"].startswith("sha256:")
    assert body["source"]["vsa_evidence_bundle_id"]


def test_ledger_events_carry_action_chain_id() -> None:
    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    events = [e for e in engine.ledger.events() if e.get("event_type") == "packet_created"]
    assert events
    assert events[-1].get("action_chain_id") == packet["action_chain_id"]
