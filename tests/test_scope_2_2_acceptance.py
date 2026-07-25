"""SCOPE 2.2 protocol-draft acceptance suite (Phase 10 / P1-16)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import yaml
from scientific_authorization_contracts import (
    AuthorizationEnvelope,
    compare_envelopes,
    operation_covers,
)

from scope import ScopeEngine
from scope.grant_runtime import RuntimeActionContext
from scope.hash import compute_hash
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"
EX = ROOT / "examples" / "protocol_change_review"

PROTOCOL_ID = "protocol-v3"
PROTOCOL_VERSION = "3"
TENANT_ID = "lab-a"
PROJECT_ID = "catalyst-7"
APPROVED_TOOL = "protocol_editor.draft_change"
CEILING = "R4_methodological_modification"
TOOL_REGISTRY_HASH = "sha256:" + ("ab" * 32)


def _control_evidence() -> dict[str, Any]:
    h = "sha256:" + ("cd" * 32)
    return {
        "requires_recording": {
            "satisfied": True,
            "artifact_id": "rec-1",
            "artifact_hash": h,
        },
        "requires_pf_core_trace": {
            "satisfied": True,
            "trace_id": "tr-1",
            "trace_hash": h,
        },
    }


def _scenario_envelope() -> AuthorizationEnvelope:
    # Narrower than the packet's requested active_protocol_update envelope.
    # protocol_version binding uses the acceptance constant "3" (plan fixture).
    return AuthorizationEnvelope.from_dict(
        {
            "family": "protocol",
            "operation": "draft",
            "target": {
                "type": "protocol",
                "protocol_id": PROTOCOL_ID,
                "protocol_version": PROTOCOL_VERSION,
            },
            "allowed_tools": [APPROVED_TOOL],
            "blocked_tools": [
                "protocol_editor.update_active_protocol",
                "robot_queue.submit",
                "lab_scheduler.prioritize",
            ],
            "cardinality": {
                "mode": "bounded",
                "maximum_uses": 2,
                "maximum_items": 1,
            },
            "environment": {
                "tenant_id": TENANT_ID,
                "project_id": PROJECT_ID,
                "institution_id": "demo-institution",
                "domain_overlay": "materials_v0.1",
            },
            "responsibility_ceiling": CEILING,
            "constraints": {
                "requires_recording": True,
                "requires_pf_core_trace": True,
            },
            "expiration": {
                "absolute_expiration": "2099-01-01T00:00:00Z",
                "expires_after": [
                    "protocol_version_change",
                    "policy_version_change",
                    "tool_registry_change",
                ],
            },
        }
    )


def _write_org_rbac(policy_dir: Path, reviewer_id: str = "r1") -> None:
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {
            "genomics_lab": {
                "tenant_id": TENANT_ID,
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


def _issue_protocol_draft_grant(
    tmp_path: Path,
) -> tuple[ScopeEngine, dict[str, Any], dict[str, Any], Ed25519Signer]:
    reviewer_key = tmp_path / "reviewer.pem"
    reviewer_pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(reviewer_key, reviewer_pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    issuer = Ed25519Signer(issuer_key)

    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    registry = {
        "version": "test-registry-v1",
        "reviewers": {
            "r1": {
                "public_key_ref": Ed25519Signer(reviewer_key).public_key_ref(),
                "public_key_file": str(reviewer_pub),
                "status": "active",
                "identity_assurance_floor": "IAL3",
                "tenant_id": TENANT_ID,
            }
        },
    }
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    _write_org_rbac(policy_dir)

    ledger = SqliteScopeLedger(tmp_path / "acceptance.sqlite", tenant_id=TENANT_ID)
    engine = ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id=TENANT_ID,
        ledger=ledger,
        issuer_verifier=issuer,
        require_production_deps=False,
        require_manifest_signature=False,
    )
    engine._issuer_signer = issuer  # type: ignore[attr-defined]

    record = json.loads((EX / "akta_record.json").read_text(encoding="utf-8"))
    trigger = json.loads((EX / "review_trigger.json").read_text(encoding="utf-8"))
    trigger = dict(trigger)
    # Packet context uses protocol-v3; grant envelope binds protocol_version=3
    # as the acceptance fixture. Requested envelope stays wider (update_active).
    trigger["scientific_context"] = {
        **dict(trigger.get("scientific_context") or {}),
        "protocol_id": PROTOCOL_ID,
        "protocol_version": "protocol-v3",
        "project_id": PROJECT_ID,
        "tenant_id": TENANT_ID,
        "tool_registry_version": TOOL_REGISTRY_HASH,
        "domain_overlay": "materials_v0.1",
        "evidence_state": "E2_preliminary_signal",
        "validation_status": "V1_literature_supported",
    }
    packet = engine.create_packet(record, trigger)
    # Provide requested envelope with protocol_version=3 so draft approval is
    # contained (target must not widen relative to the approved binding).
    requested = AuthorizationEnvelope.from_dict(
        {
            "family": "protocol",
            "operation": "update_active",
            "target": {
                "type": "protocol",
                "protocol_id": PROTOCOL_ID,
                "protocol_version": PROTOCOL_VERSION,
            },
            "allowed_tools": [
                APPROVED_TOOL,
                "protocol_editor.update_active_protocol",
            ],
            "blocked_tools": ["robot_queue.submit"],
            "environment": {
                "tenant_id": TENANT_ID,
                "project_id": PROJECT_ID,
                "domain_overlay": "materials_v0.1",
            },
            "responsibility_ceiling": CEILING,
        }
    ).to_dict()
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "protocol_draft",
            "requested_authorization_envelope": requested,
            "approved_authorization_envelope": _scenario_envelope().to_dict(),
            "rationale": "2.2 acceptance",
        },
    )
    decision = engine.sign_decision(decision, Ed25519Signer(reviewer_key))
    grant = engine.issue_grant(packet, decision, issuer_signer=issuer)
    return engine, packet, grant, issuer


def _action(
    grant: dict[str, Any],
    *,
    operation: str = "draft",
    protocol_id: str = PROTOCOL_ID,
    protocol_version: str = PROTOCOL_VERSION,
    tenant_id: str = TENANT_ID,
    project_id: str = PROJECT_ID,
    control_evidence: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> RuntimeActionContext:
    prov = grant.get("provenance") or {}
    manifest = (
        prov.get("authorization_manifest_hash")
        or prov.get("verified_policy_manifest_hash")
        or grant.get("authorization_manifest_hash")
    )
    constraints = grant.get("constraints") or {}
    ctx = RuntimeActionContext(
        requested_tool=APPROVED_TOOL,
        family="protocol",
        operation=operation,
        target={
            "type": "protocol",
            "protocol_id": protocol_id,
            "protocol_version": protocol_version,
        },
        environment={
            "tenant_id": tenant_id,
            "project_id": project_id,
            "institution_id": "demo-institution",
            "domain_overlay": "materials_v0.1",
        },
        responsibility_level=CEILING,
        item_count=1,
        protocol_version=protocol_version,
        evidence_state="E2_preliminary_signal",
        validation_status="V1_literature_supported",
        tool_registry_hash=str(
            constraints.get("tool_registry_version") or TOOL_REGISTRY_HASH
        ),
        policy_manifest_hash=str(manifest) if manifest else None,
        control_evidence=dict(
            control_evidence if control_evidence is not None else _control_evidence()
        ),
    )
    if extra:
        data = ctx.to_dict()
        data.update(extra)
        return RuntimeActionContext.from_dict(data)
    return ctx


def test_two_uses_then_exhausted_and_status(tmp_path: Path) -> None:
    engine, _packet, grant, _issuer = _issue_protocol_draft_grant(tmp_path)
    gid = grant["grant_id"]
    action = _action(grant)

    st0 = engine.grant_status(gid)
    assert st0["status"] == "active"

    r1 = engine.authorize_and_consume(gid, action, "use-1")
    assert r1.allowed and r1.consumed
    st1 = engine.grant_status(gid)
    assert st1["status"] == "active"
    assert st1["use_count"] == 1

    r2 = engine.authorize_and_consume(gid, action, "use-2")
    assert r2.allowed and r2.consumed
    st2 = engine.grant_status(gid)
    assert st2["status"] == "exhausted"

    r3 = engine.authorize_and_consume(gid, action, "use-3")
    assert not r3.allowed
    assert r3.code == "cardinality_exhausted"


def test_idempotency_replay_conflict_and_cross_grant(tmp_path: Path) -> None:
    engine, _packet, grant, _issuer = _issue_protocol_draft_grant(tmp_path)
    gid = grant["grant_id"]
    action = _action(grant)

    first = engine.authorize_and_consume(gid, action, "idem-1")
    assert first.allowed
    replay = engine.authorize_and_consume(gid, action, "idem-1")
    assert replay.allowed and replay.idempotent_replay
    assert first.event_id == replay.event_id

    other = _action(grant, extra={"model_version": "different-model"})
    conflict = engine.authorize_and_consume(gid, other, "idem-1")
    assert not conflict.allowed
    assert conflict.code == "idempotency_conflict"

    # Same key on another grant is independent.
    other_dir = tmp_path / "grant-b"
    other_dir.mkdir()
    engine_b, _p2, grant_b, _i2 = _issue_protocol_draft_grant(other_dir)
    independent = engine_b.authorize_and_consume(
        grant_b["grant_id"], _action(grant_b), "idem-1"
    )
    assert independent.allowed and independent.consumed


def test_missing_recording_and_pf_trace_fail(tmp_path: Path) -> None:
    engine, _packet, grant, _issuer = _issue_protocol_draft_grant(tmp_path)
    missing_rec = _action(
        grant,
        control_evidence={
            "requires_pf_core_trace": {
                "satisfied": True,
                "trace_id": "tr-1",
                "trace_hash": "sha256:" + ("cd" * 32),
            }
        },
    )
    pre = engine.preflight_authorize(grant["grant_id"], missing_rec)
    assert not pre.allowed
    assert pre.code in {
        "constraint_violation",
        "constraint_not_satisfied",
        "insufficient_runtime_context",
    }

    missing_pf = _action(
        grant,
        control_evidence={
            "requires_recording": {
                "satisfied": True,
                "artifact_id": "rec-1",
                "artifact_hash": "sha256:" + ("cd" * 32),
            }
        },
    )
    pre = engine.preflight_authorize(grant["grant_id"], missing_pf)
    assert not pre.allowed
    assert pre.code in {
        "constraint_violation",
        "constraint_not_satisfied",
        "insufficient_runtime_context",
    }


def test_wrong_protocol_tenant_project_fail(tmp_path: Path) -> None:
    engine, _packet, grant, _issuer = _issue_protocol_draft_grant(tmp_path)
    gid = grant["grant_id"]

    denied = engine.preflight_authorize(
        gid, _action(grant, protocol_id="protocol-v9", protocol_version="9")
    )
    assert not denied.allowed
    assert denied.code in {
        "target_not_covered",
        "insufficient_runtime_context",
        "grant_expired",
    }

    denied = engine.preflight_authorize(gid, _action(grant, tenant_id="lab-b"))
    assert not denied.allowed
    assert denied.code in {
        "environment_not_covered",
        "insufficient_runtime_context",
        "grant_expired",
    }

    denied = engine.preflight_authorize(gid, _action(grant, project_id="other-project"))
    assert not denied.allowed
    assert denied.code in {
        "environment_not_covered",
        "insufficient_runtime_context",
        "grant_expired",
    }


def test_update_active_fails(tmp_path: Path) -> None:
    engine, _packet, grant, _issuer = _issue_protocol_draft_grant(tmp_path)
    pre = engine.preflight_authorize(grant["grant_id"], _action(grant, operation="update_active"))
    assert not pre.allowed
    assert pre.code == "operation_not_covered"


def test_set_priority_incomparable_to_robot_submit() -> None:
    assert not operation_covers("queue", "robot_submit", "set_priority")
    assert not operation_covers("queue", "set_priority", "robot_submit")
    a = AuthorizationEnvelope(
        family="queue", operation="set_priority", allowed_tools=["queue.set_priority"]
    )
    b = AuthorizationEnvelope(
        family="queue", operation="robot_submit", allowed_tools=["robot_queue.submit"]
    )
    assert compare_envelopes(a, b) == "incomparable"


def test_tampered_source_and_grant_fail(tmp_path: Path) -> None:
    engine, _packet, grant, _issuer = _issue_protocol_draft_grant(tmp_path)
    action = _action(grant)

    tampered = dict(grant)
    tampered["authorization"] = dict(tampered["authorization"])
    tampered["authorization"]["allowed_tools"] = ["evil.tool"]
    engine.ledger._conn.execute(
        "UPDATE auth_artifacts SET artifact_json = ? "
        "WHERE artifact_id = ? AND tenant_id = ? AND artifact_type = 'grant'",
        (json.dumps(tampered), grant["grant_id"], TENANT_ID),
    )
    engine.ledger._conn.commit()
    denied = engine.preflight_authorize(grant["grant_id"], action)
    assert not denied.allowed
    assert denied.code in {
        "grant_not_authenticated",
        "grant_schema_invalid",
        "grant_hash_mismatch",
    }

    # Fresh grant, tamper source hash binding.
    clean = tmp_path / "source-tamper"
    clean.mkdir()
    engine2, _p2, grant2, _i2 = _issue_protocol_draft_grant(clean)
    source_tampered = dict(grant2)
    source_tampered["source"] = dict(source_tampered["source"])
    source_tampered["source"]["packet_hash"] = "sha256:" + ("ff" * 32)
    engine2.ledger._conn.execute(
        "UPDATE auth_artifacts SET artifact_json = ? "
        "WHERE artifact_id = ? AND tenant_id = ? AND artifact_type = 'grant'",
        (json.dumps(source_tampered), grant2["grant_id"], TENANT_ID),
    )
    engine2.ledger._conn.commit()
    denied = engine2.preflight_authorize(grant2["grant_id"], _action(grant2))
    assert not denied.allowed


def test_revoked_fails(tmp_path: Path) -> None:
    engine, _packet, grant, _issuer = _issue_protocol_draft_grant(tmp_path)
    engine.revoke_grant(grant["grant_id"], reason="acceptance revoke")
    denied = engine.authorize_and_consume(grant["grant_id"], _action(grant), "after-revoke")
    assert not denied.allowed
    assert denied.code == "grant_revoked"


def test_status_attestation_binds_grant_hash(tmp_path: Path) -> None:
    engine, _packet, grant, issuer = _issue_protocol_draft_grant(tmp_path)
    att = engine.issue_grant_status_attestation(
        grant["grant_id"], signer=issuer, audience="akta"
    )
    assert att["grant_hash"] == grant["grant_hash"]
    assert att.get("status_signature")
    assert compute_hash({"grant_hash": grant["grant_hash"]}).startswith("sha256:")
