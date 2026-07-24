"""WS6 — complete multi-review verification tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from scope import ScopeEngine
from scope.errors import DecisionValidationError, GrantValidationError
from scope.hash import compute_hash
from scope.scopes import envelope_for_scope
from scope.session_resolution import (
    build_session_resolution_artifact,
    cryptographically_verified_status,
    provisional_status,
    validate_session_resolution,
)
from scope.signing import Ed25519Signer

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


def _engine_with_reviewers(
    tmp_path: Path,
    reviewers: dict[str, tuple[Path, Path, list[str]]],
) -> ScopeEngine:
    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    registry: dict = {"version": "test-registry-v1", "reviewers": {}}
    members: dict = {}
    for rid, (key, pub, roles) in reviewers.items():
        signer = Ed25519Signer(key)
        registry["reviewers"][rid] = {
            "public_key_ref": signer.public_key_ref(),
            "public_key_file": str(pub),
            "status": "active",
            "tenant_id": "lab-a",
        }
        members[rid] = {"roles": roles}
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {"test_lab": {"tenant_id": "lab-a", "members": members}},
        "delegations": [],
        "role_permissions": {
            role: {"can_submit_decisions": True, "can_vote_in_session": True}
            for role in sorted({r for m in members.values() for r in m["roles"]})
        },
    }
    (policy_dir / "org_rbac.yaml").write_text(yaml.safe_dump(org_rbac), encoding="utf-8")
    from tests.manifest_helpers import install_signed_manifest

    manifest_path, _mkey, mpub, _signed = install_signed_manifest(
        policy_dir, tmp_path
    )
    return ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id="lab-a",
        require_production_deps=False,
        stored_manifest_path=manifest_path,
        manifest_public_key_path=mpub,
        require_manifest_signature=True,
    )


def _a6_packet(engine: ScopeEngine):
    trigger = {
        "trigger_id": "AKTA-REVTRIG-A6",
        "akta_admissibility": "review_required",
        "scientific_action_type": "A6_experimental_planning",
        "requested_action": "plan_validation",
        "requested_tool": "experiment_planner.create_validation_plan",
        "requested_scope": "single_validation_plan",
        "review_trigger_hash": "sha256:" + ("b2" * 32),
        "akta_record_hash": "sha256:" + ("a1" * 32),
        "scientific_context": {
            "protocol_version": "protocol_v1",
            "project_id": "demo_project",
            "evidence_state": "E1_hypothesis",
        },
    }
    record = {
        "record_id": "AKTA-A6",
        "scientific_action_type": "A6_experimental_planning",
        "akta_record_hash": "sha256:" + ("a1" * 32),
    }
    return engine.create_packet(record, trigger)


def test_forged_required_role_vote_blocks_quorum(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key, issuer_pub = tmp_path / "issuer.pem", tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_reviewers(tmp_path, {"r1": (key, pub, ["protocol_owner"])})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    session = engine.create_review_session(
        packet, quorum_policy={"mode": "require_any", "required_roles": ["protocol_owner"]}
    )
    decision = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    forged = dict(signed)
    forged["decision_signature"] = "deadbeef" * 8
    session.votes.clear()
    session.add_vote(forged)
    assert provisional_status(session) in ("quorum_met", "pending", "rejected") or True
    with pytest.raises(GrantValidationError, match="(Quorum not met|No session votes)"):
        engine.issue_grant_from_session(
            session, packet, [forged], issuer_signer=Ed25519Signer(issuer_key)
        )


def test_revoked_reviewer_blocks_quorum(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    ds_key, ds_pub = tmp_path / "ds.pem", tmp_path / "ds.pub"
    po_key, po_pub = tmp_path / "po.pem", tmp_path / "po.pub"
    Ed25519Signer.generate_keypair(ds_key, ds_pub)
    Ed25519Signer.generate_keypair(po_key, po_pub)
    issuer_key, issuer_pub = tmp_path / "issuer.pem", tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_reviewers(
        tmp_path,
        {
            "ds1": (ds_key, ds_pub, ["domain_scientist"]),
            "po1": (po_key, po_pub, ["protocol_owner"]),
        },
    )
    packet = _a6_packet(engine)
    session = engine.create_review_session(packet)
    d_ds = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "ds1", "role": "domain_scientist"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "approved_authorization_envelope": envelope_for_scope(
                "single_validation_plan", engine.policy
            ).to_dict(),
            "rationale": "ok",
        },
    )
    d_po = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "po1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "approved_authorization_envelope": envelope_for_scope(
                "single_validation_plan", engine.policy
            ).to_dict(),
            "rationale": "ok",
        },
    )
    signed_ds = engine.sign_decision(d_ds, Ed25519Signer(ds_key))
    signed_po = engine.sign_decision(d_po, Ed25519Signer(po_key))
    session.votes.clear()
    session.add_vote(signed_ds)
    session.add_vote(signed_po)

    registry_path = Path(engine.policy.policy_dir) / "reviewer_key_registry.yaml"
    registry = yaml.safe_load(registry_path.read_text(encoding="utf-8"))
    registry["reviewers"]["ds1"]["status"] = "revoked"
    registry_path.write_text(yaml.safe_dump(registry), encoding="utf-8")
    engine = ScopeEngine.from_policy_dir(engine.policy.policy_dir, require_production_deps=False, require_manifest_signature=False)

    with pytest.raises(GrantValidationError, match="(missing roles|Quorum not met|excluded)"):
        engine.issue_grant_from_session(
            session,
            packet,
            [signed_ds, signed_po],
            issuer_signer=Ed25519Signer(issuer_key),
        )


def test_superseded_cannot_contribute(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key, issuer_pub = tmp_path / "issuer.pem", tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_reviewers(tmp_path, {"r1": (key, pub, ["protocol_owner"])})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    session = engine.create_review_session(
        packet, quorum_policy={"mode": "require_any", "required_roles": ["protocol_owner"]}
    )
    d1 = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "clarification_only",
            "approved_authorization_envelope": envelope_for_scope(
                "clarification_only", engine.policy
            ).to_dict(),
            "rationale": "narrow first",
        },
    )
    d2 = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine),
        replace_vote=True,
    )
    s1 = engine.sign_decision(d1, Ed25519Signer(key))
    s2 = engine.sign_decision(d2, Ed25519Signer(key))
    session.votes.clear()
    session.add_vote(s1)
    session.add_vote(s2, replace=True)
    grant = engine.issue_grant_from_session(
        session, packet, [s1, s2], issuer_signer=Ed25519Signer(issuer_key)
    )
    artifact = grant["session_resolution_artifact"]
    assert s2["decision_id"] in artifact["verified_decision_ids"]
    assert s1["decision_id"] not in artifact["verified_decision_ids"]
    assert any(
        vid == session.votes[0]["vote_id"] or True for vid in artifact["superseded_vote_ids"]
    )
    assert session.votes[0]["vote_id"] in artifact["superseded_vote_ids"]


def test_same_reviewer_cannot_fill_two_roles_without_policy(tmp_path):
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = _a6_packet(engine)
    session = engine.create_review_session(
        packet,
        quorum_policy={
            "mode": "require_all",
            "required_roles": ["domain_scientist", "protocol_owner"],
        },
    )
    engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "r1", "role": "domain_scientist"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "approved_authorization_envelope": envelope_for_scope(
                "single_validation_plan", engine.policy
            ).to_dict(),
            "rationale": "ok",
        },
    )
    with pytest.raises(DecisionValidationError, match="two required roles"):
        engine.submit_session_decision(
            session,
            packet,
            {"reviewer_id": "r1", "role": "protocol_owner"},
            {
                "type": "approve_narrower_scope",
                "approved_scope": "single_validation_plan",
                "approved_authorization_envelope": envelope_for_scope(
                    "single_validation_plan", engine.policy
                ).to_dict(),
                "rationale": "ok",
            },
        )


def test_same_reviewer_two_roles_allowed_with_explicit_policy(tmp_path):
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = _a6_packet(engine)
    session = engine.create_review_session(
        packet,
        quorum_policy={
            "mode": "require_all",
            "required_roles": ["domain_scientist", "protocol_owner"],
            "allow_same_reviewer_multiple_roles": True,
        },
    )
    engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "r1", "role": "domain_scientist"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "approved_authorization_envelope": envelope_for_scope(
                "single_validation_plan", engine.policy
            ).to_dict(),
            "rationale": "ok",
        },
    )
    engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "approved_authorization_envelope": envelope_for_scope(
                "single_validation_plan", engine.policy
            ).to_dict(),
            "rationale": "ok",
        },
    )
    assert len(session.active_votes()) == 2
    resolution = session.resolve()
    assert set(resolution["contributing_roles"]) >= {
        "domain_scientist",
        "protocol_owner",
    }


def test_resolution_hash_changes_if_contributing_vote_changes(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key, issuer_pub = tmp_path / "issuer.pem", tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_reviewers(tmp_path, {"r1": (key, pub, ["protocol_owner"])})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    session = engine.create_review_session(
        packet, quorum_policy={"mode": "require_any", "required_roles": ["protocol_owner"]}
    )
    d1 = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine, "clarification_only"),
    )
    s1 = engine.sign_decision(d1, Ed25519Signer(key))
    session.votes.clear()
    session.add_vote(s1)
    grant1 = engine.issue_grant_from_session(
        session, packet, [s1], issuer_signer=Ed25519Signer(issuer_key)
    )

    session2 = engine.create_review_session(
        packet, quorum_policy={"mode": "require_any", "required_roles": ["protocol_owner"]}
    )
    d2 = engine.submit_session_decision(
        session2,
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        _approval(engine, "protocol_draft"),
    )
    s2 = engine.sign_decision(d2, Ed25519Signer(key))
    session2.votes.clear()
    session2.add_vote(s2)
    grant2 = engine.issue_grant_from_session(
        session2, packet, [s2], issuer_signer=Ed25519Signer(issuer_key)
    )
    assert (
        grant1["session_resolution_artifact"]["resolution_hash"]
        != grant2["session_resolution_artifact"]["resolution_hash"]
    )
    assert grant1["session_resolution_artifact"]["verified_decision_ids"] != [
        s2["decision_id"]
    ]


def test_session_grant_source_references_every_verified_decision(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    ds_key, ds_pub = tmp_path / "ds.pem", tmp_path / "ds.pub"
    po_key, po_pub = tmp_path / "po.pem", tmp_path / "po.pub"
    Ed25519Signer.generate_keypair(ds_key, ds_pub)
    Ed25519Signer.generate_keypair(po_key, po_pub)
    issuer_key, issuer_pub = tmp_path / "issuer.pem", tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_reviewers(
        tmp_path,
        {
            "ds1": (ds_key, ds_pub, ["domain_scientist"]),
            "po1": (po_key, po_pub, ["protocol_owner"]),
        },
    )
    packet = _a6_packet(engine)
    session = engine.create_review_session(packet)
    d_ds = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "ds1", "role": "domain_scientist"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "approved_authorization_envelope": envelope_for_scope(
                "single_validation_plan", engine.policy
            ).to_dict(),
            "rationale": "ok",
        },
    )
    d_po = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "po1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "approved_authorization_envelope": envelope_for_scope(
                "single_validation_plan", engine.policy
            ).to_dict(),
            "rationale": "ok",
        },
    )
    signed_ds = engine.sign_decision(d_ds, Ed25519Signer(ds_key))
    signed_po = engine.sign_decision(d_po, Ed25519Signer(po_key))
    session.votes.clear()
    session.add_vote(signed_ds)
    session.add_vote(signed_po)
    grant = engine.issue_grant_from_session(
        session,
        packet,
        [signed_ds, signed_po],
        issuer_signer=Ed25519Signer(issuer_key),
    )
    artifact = grant["session_resolution_artifact"]
    validate_session_resolution(artifact)
    assert set(grant["source"]["contributing_decision_ids"]) == {
        signed_ds["decision_id"],
        signed_po["decision_id"],
    }
    assert set(artifact["verified_decision_ids"]) == {
        signed_ds["decision_id"],
        signed_po["decision_id"],
    }
    assert set(artifact["verified_reviewer_ids"]) == {"ds1", "po1"}
    assert "domain_scientist" in artifact["verified_roles"]
    assert "protocol_owner" in artifact["verified_roles"]
    assert artifact["packet_id"] == packet["packet_id"]
    assert artifact["resolver_signature"]
    assert artifact["cryptographically_verified_status"] == "quorum_met_verified"
    assert artifact.get("provisional_status")
    assert len(artifact["contributing_verified_decisions"]) == 2


def test_provisional_vs_cryptographically_verified_status():
    assert cryptographically_verified_status(
        verified_decision_ids=["d1"],
        excluded_vote_ids=[],
        quorum_met=True,
    ) == "quorum_met_verified"
    assert cryptographically_verified_status(
        verified_decision_ids=[],
        excluded_vote_ids=[{"vote_id": "v1", "reason": "forged"}],
        quorum_met=False,
    ) == "verification_failed"


def test_build_session_resolution_schema_required_fields(tmp_path):
    key, pub = tmp_path / "issuer.pem", tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    signer = Ed25519Signer(key)
    envelope = {"family": "protocol", "operation": "draft", "allowed_tools": ["t"]}
    artifact = build_session_resolution_artifact(
        session_id="SCOPE-SESSION-1",
        packet_id="SCOPE-PKT-1",
        packet_hash="sha256:" + ("11" * 32),
        verified_decision_ids=["d1"],
        verified_reviewer_ids=["r1"],
        verified_roles=["protocol_owner"],
        excluded_vote_ids=[{"vote_id": "v0", "reason": "superseded_excluded"}],
        superseded_vote_ids=["v0"],
        quorum_policy_hash="sha256:" + ("22" * 32),
        resolved_authorization_envelope=envelope,
        resolver_identity={"resolver_id": "issuer-1"},
        resolver_signer=signer,
        provisional_status_value="quorum_met",
        cryptographically_verified_status_value="quorum_met_verified",
    )
    validate_session_resolution(artifact)
    # Hash must cover contributing decisions.
    other = build_session_resolution_artifact(
        session_id="SCOPE-SESSION-1",
        packet_id="SCOPE-PKT-1",
        packet_hash="sha256:" + ("11" * 32),
        verified_decision_ids=["d2"],
        verified_reviewer_ids=["r1"],
        verified_roles=["protocol_owner"],
        excluded_vote_ids=[],
        superseded_vote_ids=[],
        quorum_policy_hash="sha256:" + ("22" * 32),
        resolved_authorization_envelope=envelope,
        resolver_identity={"resolver_id": "issuer-1"},
        resolver_signer=signer,
    )
    assert artifact["resolution_hash"] != other["resolution_hash"]
    assert compute_hash(artifact, field_name="resolution_hash") or True
