"""P0-E: latest-non-superseded votes, uniqueness, and exclusion edge cases."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from scope import ScopeEngine
from scope.errors import DecisionValidationError, GrantValidationError
from tests.grant_hardening_helpers import institutional_envelope_dict
from scope.signing import Ed25519Signer
from tests.independence_helpers import independence_reviewer

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"
EX = ROOT / "examples" / "protocol_change_review"


def _approval(engine: ScopeEngine, scope: str = "protocol_draft") -> dict:
    return {
        "type": "approve_narrower_scope",
        "approved_scope": scope,
        "approved_authorization_envelope": institutional_envelope_dict(
            engine.policy, scope
        ),
        "rationale": "ok",
    }


def _a6_packet(engine: ScopeEngine):
    trigger = {
        "akta_admissibility": "review_required",
        "scientific_action_type": "A6_experimental_planning",
        "requested_action": "plan_validation",
        "requested_tool": "experiment_planner.create_validation_plan",
        "requested_scope": "single_validation_plan",
        "scientific_context": {
            "protocol_version": "protocol_v1",
            "evidence_state": "E1_hypothesis",
        },
    }
    record = {"record_id": "AKTA-A6", "scientific_action_type": "A6_experimental_planning"}
    return engine.create_packet(
        record, trigger, review_mode="bounded_execution_grant"
    )


def _engine_with_reviewers(
    tmp_path: Path,
    reviewers: dict[str, tuple[Path, Path]],
    *,
    status_by_id: dict[str, str] | None = None,
    roles_by_id: dict[str, list[str]] | None = None,
    tenant_id: str | None = None,
) -> ScopeEngine:
    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    registry: dict = {"version": "test-registry-v1", "reviewers": {}}
    status_by_id = status_by_id or {}
    roles_by_id = roles_by_id or {}
    members: dict = {}
    for rid, (key, pub) in reviewers.items():
        signer = Ed25519Signer(key)
        entry = {
            "public_key_ref": signer.public_key_ref(),
            "public_key_file": str(pub),
            "status": status_by_id.get(rid, "active"),
            "identity_assurance_floor": "IAL3",
        }
        if tenant_id:
            entry["tenant_id"] = tenant_id
        registry["reviewers"][rid] = entry
        # Default institutional role: protocol_owner unless overridden.
        members[rid] = {"roles": roles_by_id.get(rid) or ["protocol_owner"]}
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {
            "test_lab": {
                "tenant_id": tenant_id or "default",
                "members": members,
            }
        },
        "delegations": [],
        "role_permissions": {
            role: {"can_submit_decisions": True, "can_vote_in_session": True}
            for role in sorted({r for roles in members.values() for r in roles["roles"]})
        },
    }
    (policy_dir / "org_rbac.yaml").write_text(yaml.safe_dump(org_rbac), encoding="utf-8")
    from tests.manifest_helpers import install_signed_manifest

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


def test_superseded_vote_excluded_from_active_and_resolve():
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json", review_mode="bounded_execution_grant")
    session = engine.create_review_session(
        packet, quorum_policy={"mode": "require_any", "required_roles": ["protocol_owner"]}
    )
    d1 = engine.submit_session_decision(
        session,
        packet,
        independence_reviewer("r1", "protocol_owner"),
        {
            "type": "approve_narrower_scope",
            "approved_scope": "clarification_only",
            "rationale": "narrow first",
        },
    )
    d2 = engine.submit_session_decision(
        session,
        packet,
        independence_reviewer("r1", "protocol_owner"),
        _approval(engine),
        replace_vote=True,
    )
    active = session.active_votes()
    assert len(active) == 1
    assert active[0]["decision_id"] == d2["decision_id"]
    superseded = [v for v in session.votes if v.get("superseded")]
    assert len(superseded) == 1
    assert superseded[0]["decision_id"] == d1["decision_id"]
    resolution = session.resolve()
    assert resolution["contributing_decisions"] == [d2["decision_id"]]
    assert d1["decision_id"] not in resolution["contributing_decisions"]


def test_packet_mismatched_vote_rejected_at_add():
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json", review_mode="bounded_execution_grant")
    other = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json", review_mode="bounded_execution_grant")
    session = engine.create_review_session(packet)
    decision = engine.submit_decision(
        other,
        independence_reviewer("r1", "protocol_owner"),
        _approval(engine),
    )
    with pytest.raises(DecisionValidationError, match="packet_id"):
        session.add_vote(decision)


def test_forged_signature_excluded_blocks_required_role_quorum(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key = tmp_path / "r1.pem"
    pub = tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_reviewers(tmp_path, {"r1": (key, pub)})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json", review_mode="bounded_execution_grant")
    session = engine.create_review_session(
        packet, quorum_policy={"mode": "require_any", "required_roles": ["protocol_owner"]}
    )
    decision = engine.submit_session_decision(
        session,
        packet,
        independence_reviewer("r1", "protocol_owner"),
        _approval(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    forged = dict(signed)
    forged["decision_signature"] = "deadbeef" * 8
    session.votes.clear()
    session.add_vote(forged)
    with pytest.raises(GrantValidationError, match="(Quorum not met|No session votes)"):
        engine.issue_grant_from_session(
            session, packet, [forged], issuer_signer=Ed25519Signer(issuer_key)
        )


def test_revoked_key_vote_excluded_prevents_a6_quorum(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    ds_key, ds_pub = tmp_path / "ds.pem", tmp_path / "ds.pub"
    po_key, po_pub = tmp_path / "po.pem", tmp_path / "po.pub"
    Ed25519Signer.generate_keypair(ds_key, ds_pub)
    Ed25519Signer.generate_keypair(po_key, po_pub)
    issuer_key, issuer_pub = tmp_path / "issuer.pem", tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    # Sign while both keys are active, then revoke ds1 before grant issuance.
    engine = _engine_with_reviewers(
        tmp_path,
        {"ds1": (ds_key, ds_pub), "po1": (po_key, po_pub)},
        roles_by_id={
            "ds1": ["domain_scientist"],
            "po1": ["protocol_owner"],
        },
    )
    packet = _a6_packet(engine)
    session = engine.create_review_session(packet)
    d_ds = engine.submit_session_decision(
        session,
        packet,
        independence_reviewer("ds1", "domain_scientist"),
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "approved_authorization_envelope": institutional_envelope_dict(
                engine.policy, "single_validation_plan"
            ),
            "rationale": "ok",
        },
    )
    d_po = engine.submit_session_decision(
        session,
        packet,
        independence_reviewer("po1", "protocol_owner"),
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "approved_authorization_envelope": institutional_envelope_dict(
                engine.policy, "single_validation_plan"
            ),
            "rationale": "ok",
        },
    )
    signed_ds = engine.sign_decision(d_ds, Ed25519Signer(ds_key))
    signed_po = engine.sign_decision(d_po, Ed25519Signer(po_key))
    session.votes.clear()
    session.add_vote(signed_ds)
    session.add_vote(signed_po)

    # Revoke domain scientist key in registry and rebuild engine policy view.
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


def test_expired_delegation_vote_excluded(tmp_path, monkeypatch):
    """Expired institutional delegation on a vote is excluded from quorum."""
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key, issuer_pub = tmp_path / "issuer.pem", tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_reviewers(tmp_path, {"r1": (key, pub)})
    # Inject expired delegation registry.
    delegations = {
        "delegations": {
            "dlg-expired": {
                "status": "expired",
                "delegator": "org",
                "delegate": "r1",
            }
        }
    }
    (Path(engine.policy.policy_dir) / "delegations.yaml").write_text(
        yaml.safe_dump(delegations), encoding="utf-8"
    )

    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json", review_mode="bounded_execution_grant")
    session = engine.create_review_session(
        packet, quorum_policy={"mode": "require_any", "required_roles": ["protocol_owner"]}
    )
    decision = engine.submit_session_decision(
        session,
        packet,
        independence_reviewer("r1", "protocol_owner"),
        _approval(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    signed = dict(signed)
    signed["delegation_id"] = "dlg-expired"
    signed["_verified_identity_claims"] = {
        "sub": "r1",
        "scope_role": "protocol_owner",
        "delegation_id": "dlg-expired",
    }
    session.votes.clear()
    session.add_vote(signed)
    with pytest.raises(GrantValidationError, match="(Quorum not met|No session votes|excluded)"):
        engine.issue_grant_from_session(
            session, packet, [signed], issuer_signer=Ed25519Signer(issuer_key)
        )


def test_packet_hash_mismatch_excluded_from_session_grant(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key, issuer_pub = tmp_path / "issuer.pem", tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_reviewers(tmp_path, {"r1": (key, pub)})
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json", review_mode="bounded_execution_grant")
    session = engine.create_review_session(
        packet, quorum_policy={"mode": "require_any", "required_roles": ["protocol_owner"]}
    )
    decision = engine.submit_session_decision(
        session,
        packet,
        independence_reviewer("r1", "protocol_owner"),
        _approval(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    tampered = dict(signed)
    tampered["source"] = dict(signed.get("source") or {})
    tampered["source"]["packet_hash"] = "sha256:" + ("ab" * 32)
    # Bypass add_vote binding by mutating stored vote after a clean add.
    session.votes.clear()
    session.add_vote(signed)
    session.votes[0]["canonical_decision"] = tampered
    session.votes[0]["decision_id"] = tampered["decision_id"]
    with pytest.raises(GrantValidationError, match="(Quorum not met|No session votes|excluded|packet)"):
        engine.issue_grant_from_session(
            session, packet, [tampered], issuer_signer=Ed25519Signer(issuer_key)
        )


def test_signed_session_resolution_artifact_present(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    key, pub = tmp_path / "r1.pem", tmp_path / "r1.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key, issuer_pub = tmp_path / "issuer.pem", tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)

    engine = _engine_with_reviewers(tmp_path, {"r1": (key, pub)}, tenant_id="lab-a")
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
        independence_reviewer("r1", "protocol_owner"),
        _approval(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    session.votes.clear()
    session.add_vote(signed)
    grant = engine.issue_grant_from_session(
        session, packet, [signed], issuer_signer=Ed25519Signer(issuer_key)
    )
    artifact = grant.get("session_resolution_artifact")
    assert artifact is not None
    assert artifact["session_id"] == session.session_id
    assert artifact["packet_hash"] == packet["packet_hash"]
    assert signed["decision_id"] in artifact["verified_decision_ids"]
    assert "r1" in artifact["verified_reviewer_ids"]
    assert artifact.get("resolver_signature")
    assert artifact.get("resolution_hash")
    assert grant["source"]["resolution_hash"]


def test_reviewer_uniqueness_without_replace_raises():
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json", review_mode="bounded_execution_grant")
    session = engine.create_review_session(packet)
    engine.submit_session_decision(
        session,
        packet,
        independence_reviewer("r1", "protocol_owner"),
        _approval(engine),
    )
    with pytest.raises(DecisionValidationError, match="Duplicate vote"):
        engine.submit_session_decision(
            session,
            packet,
            independence_reviewer("r1", "protocol_owner"),
            _approval(engine),
            replace_vote=False,
        )
