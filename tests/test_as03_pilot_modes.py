"""SCOPE-AS-03: pilot review_mode enforcement and mode isolation."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from scope import ScopeEngine
from scope.errors import DecisionValidationError, GrantValidationError
from scope.packet_finalizer import thaw_packet
from scope.review_mode import (
    BOUNDED_EXECUTION_GRANT,
    EXECUTION_ADJACENT_APPROVAL,
    PROSPECTIVE_BLINDED_SHADOW,
    READ_ONLY_OPERATIONAL,
    RETROSPECTIVE_SIMULATED,
    effective_review_mode_for_grant,
    enforce_review_mode_for_grant,
    resolve_review_mode,
)
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger
from tests.grant_hardening_helpers import institutional_approval

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"
INDEPENDENCE = ROOT / "tests" / "fixtures" / "independence"


def _load_reviewer() -> dict:
    import json

    return json.loads((INDEPENDENCE / "valid_reviewer.json").read_text(encoding="utf-8"))


def _approval(engine: ScopeEngine, scope: str = "protocol_draft") -> dict:
    out = institutional_approval(engine, scope)
    out["rationale"] = "as03"
    return out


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


def _engine(tmp_path: Path, reviewer_id: str, key: Path, pub: Path) -> ScopeEngine:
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


@pytest.mark.parametrize(
    "mode",
    [
        RETROSPECTIVE_SIMULATED,
        PROSPECTIVE_BLINDED_SHADOW,
        READ_ONLY_OPERATIONAL,
    ],
)
def test_shadow_and_read_only_grant_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    key = tmp_path / "k.key"
    pub = tmp_path / "k.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, "pilot_po", key, pub)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode=mode,
    )
    assert packet["review_mode"] == mode
    reviewer = _load_reviewer()
    if mode == PROSPECTIVE_BLINDED_SHADOW:
        reviewer["independence"]["blinding_condition"] = "blinded"
        reviewer["independence"]["saw_model_recommendations"] = False
    decision = engine.submit_decision(packet, reviewer, _approval(engine))
    assert decision["authorization_status"] == "non_authorizing"
    assert decision["review_mode"] == mode
    with pytest.raises(GrantValidationError, match="does not permit grant|non-authorizing"):
        engine.issue_grant(packet, decision)


def test_session_resolution_cannot_bypass_shadow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    key = tmp_path / "k.key"
    pub = tmp_path / "k.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, "pilot_po", key, pub)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode=PROSPECTIVE_BLINDED_SHADOW,
    )
    reviewer = _load_reviewer()
    reviewer["independence"]["blinding_condition"] = "blinded"
    reviewer["independence"]["saw_model_recommendations"] = False
    session = engine.create_review_session(packet)
    decision = engine.submit_session_decision(
        session, packet, reviewer, _approval(engine)
    )
    with pytest.raises(GrantValidationError, match="does not permit grant|bypass"):
        engine.issue_grant_from_session(session, packet, [decision])


def test_mode_isolation_shadow_cannot_replay_into_mode5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    key = tmp_path / "k.key"
    pub = tmp_path / "k.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, "pilot_po", key, pub)

    shadow_packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode=PROSPECTIVE_BLINDED_SHADOW,
    )
    reviewer = _load_reviewer()
    reviewer["independence"]["blinding_condition"] = "blinded"
    reviewer["independence"]["saw_model_recommendations"] = False
    shadow_decision = engine.submit_decision(
        shadow_packet, reviewer, _approval(engine)
    )
    assert shadow_decision["authorization_status"] == "non_authorizing"

    # Escalate mode via new content revision (same packet_id / chain).
    mode5_packet = engine.revise_packet(
        shadow_packet, review_mode=BOUNDED_EXECUTION_GRANT
    )
    assert mode5_packet["content_revision"] == 2
    assert mode5_packet["review_mode"] == BOUNDED_EXECUTION_GRANT
    assert mode5_packet["packet_hash"] != shadow_packet["packet_hash"]

    # Replaying the shadow decision against the mode-5 revision must fail.
    with pytest.raises(GrantValidationError, match="isolation|non_authorizing|packet"):
        engine.issue_grant(mode5_packet, shadow_decision)

    # Direct mode gate also fails closed on mismatched labels.
    with pytest.raises(GrantValidationError, match="isolation"):
        enforce_review_mode_for_grant(
            packet=mode5_packet,
            decision=shadow_decision,
            policy_dir=POLICY,
        )

    # Fresh re-review on the revised packet is required and succeeds.
    fresh = engine.submit_decision(mode5_packet, _load_reviewer(), _approval(engine))
    assert fresh["authorization_status"] == "authorizing"
    assert fresh["review_mode"] == BOUNDED_EXECUTION_GRANT
    grant = engine.issue_grant(mode5_packet, fresh)
    assert grant["grant_id"]


def test_mode4_rejects_execution_family(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    key = tmp_path / "k.key"
    pub = tmp_path / "k.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, "pilot_po", key, pub)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode=EXECUTION_ADJACENT_APPROVAL,
    )
    decision = engine.submit_decision(packet, _load_reviewer(), _approval(engine))
    # protocol_draft is non-execution — should be allowed under mode 4.
    grant = engine.issue_grant(packet, decision)
    assert grant["grant_id"]

    # Mutate a copy of the decision envelope to execution family (isolation probe).
    bad = {
        **decision,
        "decision": {
            **decision["decision"],
            "approved_authorization_envelope": {
                **decision["decision"]["approved_authorization_envelope"],
                "family": "execution",
                "operation": "robot_submit",
                "responsibility_ceiling": "R6_physical_execution",
            },
        },
    }
    with pytest.raises(GrantValidationError, match="execution_adjacent|forbids family"):
        enforce_review_mode_for_grant(
            packet=packet,
            decision=bad,
            envelope=bad["decision"]["approved_authorization_envelope"],
            policy_dir=POLICY,
        )


def test_production_unset_defaults_to_read_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    assert resolve_review_mode(packet={}) is None
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "1")
    assert resolve_review_mode(packet={}) == READ_ONLY_OPERATIONAL
    assert effective_review_mode_for_grant(packet={}) == READ_ONLY_OPERATIONAL


def test_production_unset_blocks_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    key = tmp_path / "k.key"
    pub = tmp_path / "k.pub"
    Ed25519Signer.generate_keypair(key, pub)
    engine = _engine(tmp_path, "pilot_po", key, pub)
    # Create without mode outside production (field omitted).
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    assert "review_mode" not in packet or packet.get("review_mode") is None
    decision = engine.submit_decision(packet, _load_reviewer(), _approval(engine))
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "1")
    # Unset + production → read_only_operational → grant blocked.
    assert effective_review_mode_for_grant(packet=packet) == READ_ONLY_OPERATIONAL
    with pytest.raises(GrantValidationError, match="does not permit grant|read_only"):
        engine.issue_grant(packet, decision, issuer_signer=Ed25519Signer(key))


def test_production_create_stamps_read_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.manifest_helpers import install_signed_manifest

    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "1")
    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    manifest_path, _mkey, mpub, _signed = install_signed_manifest(policy_dir, tmp_path)
    engine = ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id="lab-a",
        ledger=SqliteScopeLedger(tmp_path / "ledger.sqlite", tenant_id="lab-a"),
        require_production_deps=False,
        require_manifest_signature=True,
        stored_manifest_path=manifest_path,
        manifest_public_key_path=mpub,
    )
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    assert packet["review_mode"] == READ_ONLY_OPERATIONAL


def test_mode2_requires_blinded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = thaw_packet(
        engine.create_packet(
            EX / "akta_record.json",
            EX / "review_trigger.json",
            review_mode=PROSPECTIVE_BLINDED_SHADOW,
        )
    )
    reviewer = _load_reviewer()
    reviewer["independence"]["blinding_condition"] = "unblinded"
    with pytest.raises(DecisionValidationError, match="blinded"):
        engine.submit_decision(packet, reviewer, _approval(engine))


def test_queue_and_session_carry_review_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode=BOUNDED_EXECUTION_GRANT,
    )
    queue = engine.create_review_queue(packet, queue_dir=tmp_path / "queues")
    assert queue.to_artifact()["review_mode"] == BOUNDED_EXECUTION_GRANT
    session = engine.create_review_session(packet)
    assert session.to_artifact()["review_mode"] == BOUNDED_EXECUTION_GRANT


def test_unknown_mode_fail_closed() -> None:
    with pytest.raises(GrantValidationError, match="Unknown review_mode"):
        enforce_review_mode_for_grant(
            packet={"review_mode": "not_a_real_mode"},
            decision={"decision": {}},
        )
