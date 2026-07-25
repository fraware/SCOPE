"""WS3 immutable grant finalizer tests."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest
import yaml

from scope import ScopeEngine
from scope.grant_finalizer import (
    FinalizedGrant,
    GrantDraft,
    finalize_and_sign_grant,
    thaw_grant,
)
from scope.hash import verify_hash
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger
from tests.grant_hardening_helpers import institutional_approval
from tests.independence_helpers import independence_reviewer

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"


def _approval_input(engine: ScopeEngine, scope: str = "protocol_draft") -> dict:
    return institutional_approval(engine, scope)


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
        issuer_verifier=Ed25519Signer(key),  # placeholder; tests pass real issuer separately
        require_production_deps=False,
    )


def test_single_decision_returned_grant_signature_verifies(tmp_path) -> None:
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    issuer = Ed25519Signer(issuer_key)

    engine = _engine_with_registry(tmp_path, "r1", key, pub)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet,
        independence_reviewer("r1"),
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    grant = engine.issue_grant(packet, signed, issuer_signer=issuer)

    assert isinstance(grant, FinalizedGrant)
    assert grant.frozen
    assert grant["grant_signature"]
    assert grant["signature_algorithm"] == "Ed25519"
    assert grant["issuer"]["issuer_key_id"] == issuer.public_key_ref()
    assert verify_hash(thaw_grant(grant), "grant_hash")
    assert engine.verify_grant(thaw_grant(grant), issuer)


def test_session_returned_grant_signature_verifies(tmp_path) -> None:
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    issuer = Ed25519Signer(issuer_key)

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
        independence_reviewer("r1"),
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    session.votes.clear()
    session.add_vote(signed)
    grant = engine.issue_grant_from_session(
        session, packet, [signed], issuer_signer=issuer
    )

    assert isinstance(grant, FinalizedGrant)
    assert grant["grant_signature"]
    assert grant["source"]["session_id"] == session.session_id
    assert grant.get("session_resolution_artifact")
    assert engine.verify_grant(thaw_grant(grant), issuer)


def test_any_post_signature_mutation_invalidates_grant(tmp_path) -> None:
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    issuer = Ed25519Signer(issuer_key)

    engine = _engine_with_registry(tmp_path, "r1", key, pub)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet,
        independence_reviewer("r1"),
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    grant = engine.issue_grant(packet, signed, issuer_signer=issuer)

    with pytest.raises(TypeError, match="immutable"):
        grant["grant_id"] = "SCOPE-GRANT-TAMPERED"

    mutable = thaw_grant(grant)
    mutable["authorization"] = dict(mutable["authorization"])
    mutable["authorization"]["allowed_tools"] = ["evil.tool"]
    assert not verify_hash(mutable, "grant_hash")
    assert not engine.verify_grant(mutable, issuer)


def test_finalizer_is_deterministic_except_declared_ids_and_time(tmp_path) -> None:
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    issuer = Ed25519Signer(issuer_key)

    engine = _engine_with_registry(tmp_path, "r1", key, pub)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet,
        independence_reviewer("r1"),
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    grant = engine.issue_grant(packet, signed, issuer_signer=issuer)
    draft_body = thaw_grant(grant)
    for drop in (
        "grant_hash",
        "grant_signature",
        "signed_payload_hash",
        "signature_algorithm",
    ):
        draft_body.pop(drop, None)
    draft_body["issuer"] = dict(draft_body["issuer"])
    draft_body["issuer"]["issuer_key_id"] = None
    draft_body["grant_id"] = "SCOPE-GRANT-FIXED"
    draft_body["created_at"] = "2026-01-01T00:00:00Z"

    finalized_a = finalize_and_sign_grant(GrantDraft(body=copy.deepcopy(draft_body)), issuer)
    finalized_b = finalize_and_sign_grant(GrantDraft(body=copy.deepcopy(draft_body)), issuer)
    assert thaw_grant(finalized_a) == thaw_grant(finalized_b)
    assert finalized_a["grant_hash"] == finalized_b["grant_hash"]
    assert finalized_a["grant_signature"] == finalized_b["grant_signature"]
