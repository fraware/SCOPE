"""P0 release gate: integrated protocol-modification acceptance scenario.

Grant allows only:
  family=protocol, operation=draft, target protocol-v3,
  tenant lab-a, project catalyst-7, tool protocol_editor.draft_change,
  max uses/items 1, ceiling R4, requires_recording + requires_pf_core_trace.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import yaml
from scientific_authorization_contracts.hashing import canonical_json

from adapters.pcs.export_artifact import export_pcs_artifact, validate_pcs_export
from adapters.pf_core.export_obligation import export_pf_obligation, validate_pf_export
from scope import ScopeEngine
from scope.authorization_envelope import AuthorizationEnvelope
from scope.grant_finalizer import FinalizedGrant, thaw_grant
from scope.grant_profiles import validate_grant_against_profile
from scope.grant_runtime import RuntimeActionContext
from scope.hash import compute_hash, verify_hash
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger
from scope.trust_manifest import build_authorization_manifest

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"
EX = ROOT / "examples" / "protocol_change_review"

TOOL_REGISTRY_HASH = "sha256:" + ("ab" * 32)
PROTOCOL_ID = "protocol-v3"
TENANT_ID = "lab-a"
PROJECT_ID = "catalyst-7"
APPROVED_TOOL = "protocol_editor.draft_change"
CEILING = "R4_methodological_modification"


def _scenario_envelope() -> AuthorizationEnvelope:
    return AuthorizationEnvelope.from_dict(
        {
            "family": "protocol",
            "operation": "draft",
            "target": {
                "type": "protocol",
                "protocol_id": PROTOCOL_ID,
                "protocol_version": PROTOCOL_ID,
            },
            "allowed_tools": [APPROVED_TOOL],
            "blocked_tools": [
                "protocol_editor.update_active_protocol",
                "robot_queue.submit",
                "lab_scheduler.prioritize",
            ],
            "cardinality": {
                "mode": "single",
                "maximum_uses": 1,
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


def _approval_input() -> dict[str, Any]:
    env = _scenario_envelope()
    return {
        "type": "approve_narrower_scope",
        "approved_scope": "protocol_draft",
        "approved_authorization_envelope": env.to_dict(),
        "rationale": "Draft-only protocol modification for catalyst-7 / protocol-v3.",
        "rejected_scope": ["active_protocol_update", "robot_queue_submission"],
    }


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


def _packet_inputs() -> tuple[dict[str, Any], dict[str, Any]]:
    record = json.loads((EX / "akta_record.json").read_text(encoding="utf-8"))
    trigger = json.loads((EX / "review_trigger.json").read_text(encoding="utf-8"))
    trigger = dict(trigger)
    trigger["scientific_context"] = {
        **dict(trigger.get("scientific_context") or {}),
        "protocol_id": PROTOCOL_ID,
        "protocol_version": PROTOCOL_ID,
        "project_id": PROJECT_ID,
        "tenant_id": TENANT_ID,
        "tool_registry_version": TOOL_REGISTRY_HASH,
        "evidence_state": "E2_preliminary_signal",
        "validation_status": "V1_literature_supported",
        "domain_overlay": "materials_v0.1",
    }
    return record, trigger


def _build_engine(
    tmp_path: Path,
    *,
    issuer: Ed25519Signer,
    reviewer_key: Path,
    reviewer_pub: Path,
) -> ScopeEngine:
    policy_dir = tmp_path / "policy"
    if policy_dir.exists():
        shutil.rmtree(policy_dir)
    shutil.copytree(POLICY, policy_dir)
    reviewer = Ed25519Signer(reviewer_key)
    registry = {
        "version": "test-registry-v1",
        "reviewers": {
            "r1": {
                "public_key_ref": reviewer.public_key_ref(),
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
    return ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id=TENANT_ID,
        ledger=ledger,
        issuer_verifier=issuer,
        require_production_deps=False,
    )


def _issue_signed_grant(
    tmp_path: Path,
    *,
    absolute_expiration: str | None = None,
) -> tuple[ScopeEngine, dict[str, Any], dict[str, Any], dict[str, Any], Ed25519Signer]:
    reviewer_key = tmp_path / "reviewer.pem"
    reviewer_pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(reviewer_key, reviewer_pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    issuer = Ed25519Signer(issuer_key)

    engine = _build_engine(
        tmp_path,
        issuer=issuer,
        reviewer_key=reviewer_key,
        reviewer_pub=reviewer_pub,
    )
    record, trigger = _packet_inputs()
    packet = engine.create_packet(record, trigger)
    approval = _approval_input()
    if absolute_expiration is not None:
        env = dict(approval["approved_authorization_envelope"])
        exp = dict(env.get("expiration") or {})
        exp["absolute_expiration"] = absolute_expiration
        env["expiration"] = exp
        approval["approved_authorization_envelope"] = env

    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        approval,
    )
    signed = engine.sign_decision(decision, Ed25519Signer(reviewer_key))
    grant = engine.issue_grant(packet, signed, issuer_signer=issuer)
    assert isinstance(grant, FinalizedGrant)
    grant_dict = thaw_grant(grant)
    validate_grant_against_profile(grant_dict, profile="institutional")
    return engine, packet, signed, grant_dict, issuer


def _bound_manifest_hash(grant: dict[str, Any]) -> str:
    prov = grant.get("provenance") or {}
    value = (
        prov.get("authorization_manifest_hash")
        or prov.get("verified_policy_manifest_hash")
        or grant.get("authorization_manifest_hash")
        or build_authorization_manifest(POLICY).get("manifest_hash")
    )
    assert value
    return str(value)


def _full_action(grant: dict[str, Any], packet: dict[str, Any]) -> RuntimeActionContext:
    return RuntimeActionContext(
        requested_tool=APPROVED_TOOL,
        family="protocol",
        operation="draft",
        target={
            "type": "protocol",
            "protocol_id": PROTOCOL_ID,
            "protocol_version": PROTOCOL_ID,
        },
        environment={
            "tenant_id": TENANT_ID,
            "project_id": PROJECT_ID,
            "institution_id": "demo-institution",
            "domain_overlay": "materials_v0.1",
        },
        responsibility_level=CEILING,
        item_count=1,
        protocol_version=packet["scientific_context"].get("protocol_version"),
        evidence_state=packet["scientific_context"].get("evidence_state"),
        validation_status=packet["scientific_context"].get("validation_status"),
        tool_registry_hash=TOOL_REGISTRY_HASH,
        policy_manifest_hash=_bound_manifest_hash(grant),
        control_evidence={
            "requires_recording": {
                "satisfied": True,
                "artifact_id": "rec-1",
                "artifact_hash": "sha256:" + ("cd" * 32),
            },
            "requires_pf_core_trace": {
                "satisfied": True,
                "trace_id": "tr-1",
                "trace_hash": "sha256:" + ("cd" * 32),
            },
        },
    )


def _artifact_hash(payload: Any) -> str:
    if isinstance(payload, dict):
        return compute_hash(payload)
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def write_acceptance_artifact_pack(
    out_dir: Path,
    *,
    packet: dict[str, Any],
    decision: dict[str, Any],
    grant: dict[str, Any],
    engine: ScopeEngine,
    session_resolution: dict[str, Any] | None = None,
) -> Path:
    """Write the release-gate artifact pack (PF, PCS, lifecycle, hashes)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    grant_id = grant["grant_id"]
    lifecycle = list(engine.ledger.events_for_grant(grant_id))
    pf = export_pf_obligation(grant)
    validate_pf_export(pf, grant)

    pcs_dir = out / "pcs"
    export_pcs_artifact(
        packet,
        decision,
        grant,
        pcs_dir,
        ledger_events=lifecycle,
    )
    validate_pcs_export(pcs_dir)

    artifacts: dict[str, Any] = {
        "verified_decision.json": decision,
        "signed_grant.json": grant,
        "lifecycle_events.json": lifecycle,
        "pf_obligation.json": pf,
        "packet.json": packet,
    }
    if session_resolution is not None:
        artifacts["signed_session_resolution.json"] = session_resolution

    hashes: dict[str, str] = {}
    for name, payload in artifacts.items():
        path = out / name
        path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        hashes[name] = _artifact_hash(payload)

    pcs_manifest = json.loads(
        (pcs_dir / "release_manifest.json").read_text(encoding="utf-8")
    )
    hashes["pcs/release_manifest.json"] = compute_hash(pcs_manifest)

    pack_manifest = {
        "pack_version": "scope-protocol-modification-acceptance-v2.1",
        "grant_id": grant_id,
        "grant_hash": grant.get("grant_hash"),
        "decision_id": decision.get("decision_id"),
        "decision_hash": decision.get("decision_hash"),
        "packet_id": packet.get("packet_id"),
        "packet_hash": packet.get("packet_hash"),
        "authorization_manifest_hash": _bound_manifest_hash(grant),
        "tool_registry_hash": TOOL_REGISTRY_HASH,
        "lifecycle_event_count": len(lifecycle),
        "lifecycle_event_types": sorted(
            {str(e.get("event_type")) for e in lifecycle if e.get("event_type")}
        ),
        "artifact_hashes": hashes,
        "pcs_manifest_hashes": pcs_manifest.get("hashes"),
        "envelope": grant["authorization"]["authorization_envelope"],
    }
    (out / "acceptance_pack_manifest.json").write_text(
        json.dumps(pack_manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return out


def test_protocol_modification_acceptance_scenario(tmp_path: Path) -> None:
    engine, packet, decision, grant, issuer = _issue_signed_grant(tmp_path)

    env = grant["authorization"]["authorization_envelope"]
    assert env["family"] == "protocol"
    assert env["operation"] == "draft"
    assert env["target"]["protocol_id"] == PROTOCOL_ID
    assert env["environment"]["tenant_id"] == TENANT_ID
    assert env["environment"]["project_id"] == PROJECT_ID
    assert env["environment"]["domain_overlay"] == "materials_v0.1"
    assert env["allowed_tools"] == [APPROVED_TOOL]
    assert env["cardinality"]["maximum_uses"] == 1
    assert env["cardinality"]["maximum_items"] == 1
    assert env["responsibility_ceiling"] == CEILING
    assert grant["constraints"]["requires_recording"] is True
    assert grant["constraints"]["requires_pf_core_trace"] is True
    assert grant["constraints"]["tool_registry_version"] == TOOL_REGISTRY_HASH
    assert verify_hash(grant, "grant_hash")
    assert engine.verify_grant(grant, issuer)

    action = _full_action(grant, packet)

    # Negative preflights before consume (grant still unused).
    active = RuntimeActionContext(
        requested_tool=APPROVED_TOOL,
        family="protocol",
        operation="update_active",
        target=dict(action.target),
        environment=dict(action.environment),
        responsibility_level=CEILING,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
        tool_registry_hash=TOOL_REGISTRY_HASH,
        policy_manifest_hash=action.policy_manifest_hash,
    )
    denied = engine.preflight_authorize(grant["grant_id"], active)
    assert denied.allowed is False
    assert denied.code == "operation_not_covered"

    wrong_protocol = RuntimeActionContext(
        requested_tool=APPROVED_TOOL,
        family="protocol",
        operation="draft",
        target={
            "type": "protocol",
            "protocol_id": "protocol-v9",
            "protocol_version": "protocol-v9",
        },
        environment=dict(action.environment),
        responsibility_level=CEILING,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
        tool_registry_hash=TOOL_REGISTRY_HASH,
        policy_manifest_hash=action.policy_manifest_hash,
    )
    denied = engine.preflight_authorize(grant["grant_id"], wrong_protocol)
    assert denied.allowed is False
    assert denied.code == "target_not_covered"

    wrong_tenant = RuntimeActionContext(
        requested_tool=APPROVED_TOOL,
        family="protocol",
        operation="draft",
        target=dict(action.target),
        environment={
            "tenant_id": "lab-b",
            "project_id": PROJECT_ID,
            "institution_id": "demo-institution",
            "domain_overlay": "materials_v0.1",
        },
        responsibility_level=CEILING,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
        tool_registry_hash=TOOL_REGISTRY_HASH,
        policy_manifest_hash=action.policy_manifest_hash,
    )
    denied = engine.preflight_authorize(grant["grant_id"], wrong_tenant)
    assert denied.allowed is False
    assert denied.code == "environment_not_covered"

    missing_tenant = RuntimeActionContext(
        requested_tool=APPROVED_TOOL,
        family="protocol",
        operation="draft",
        target=dict(action.target),
        environment={"project_id": PROJECT_ID, "domain_overlay": "materials_v0.1"},
        responsibility_level=CEILING,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
        tool_registry_hash=TOOL_REGISTRY_HASH,
        policy_manifest_hash=action.policy_manifest_hash,
    )
    denied = engine.preflight_authorize(grant["grant_id"], missing_tenant)
    assert denied.allowed is False
    assert denied.code == "insufficient_runtime_context"

    missing_target = RuntimeActionContext(
        requested_tool=APPROVED_TOOL,
        family="protocol",
        operation="draft",
        target={},
        environment=dict(action.environment),
        responsibility_level=CEILING,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
        tool_registry_hash=TOOL_REGISTRY_HASH,
        policy_manifest_hash=action.policy_manifest_hash,
    )
    denied = engine.preflight_authorize(grant["grant_id"], missing_target)
    assert denied.allowed is False
    assert denied.code == "insufficient_runtime_context"

    unapproved_tool = RuntimeActionContext(
        requested_tool="protocol_editor.update_active_protocol",
        family="protocol",
        operation="draft",
        target=dict(action.target),
        environment=dict(action.environment),
        responsibility_level=CEILING,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
        tool_registry_hash=TOOL_REGISTRY_HASH,
        policy_manifest_hash=action.policy_manifest_hash,
    )
    denied = engine.preflight_authorize(grant["grant_id"], unapproved_tool)
    assert denied.allowed is False
    assert denied.code in {"tool_not_allowed", "tool_blocked"}

    changed_manifest = RuntimeActionContext(
        requested_tool=APPROVED_TOOL,
        family="protocol",
        operation="draft",
        target=dict(action.target),
        environment=dict(action.environment),
        responsibility_level=CEILING,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
        tool_registry_hash=TOOL_REGISTRY_HASH,
        policy_manifest_hash="sha256:" + ("ff" * 32),
    )
    denied = engine.preflight_authorize(grant["grant_id"], changed_manifest)
    assert denied.allowed is False
    assert denied.code == "grant_expired"

    changed_registry = RuntimeActionContext(
        requested_tool=APPROVED_TOOL,
        family="protocol",
        operation="draft",
        target=dict(action.target),
        environment=dict(action.environment),
        responsibility_level=CEILING,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
        tool_registry_hash="sha256:" + ("cd" * 32),
        policy_manifest_hash=action.policy_manifest_hash,
    )
    denied = engine.preflight_authorize(grant["grant_id"], changed_registry)
    assert denied.allowed is False
    assert denied.code == "grant_expired"

    # First draft succeeds once.
    pre = engine.preflight_authorize(grant["grant_id"], action)
    assert pre.allowed is True
    assert pre.consumed is False
    first = engine.authorize_and_consume(grant["grant_id"], action, "draft-use-1")
    assert first.allowed is True
    assert first.consumed is True
    assert engine.ledger.grant_use_count(grant["grant_id"]) == 1

    # Second use fails (cardinality).
    second = engine.authorize_and_consume(grant["grant_id"], action, "draft-use-2")
    assert second.allowed is False
    assert second.code == "cardinality_exhausted"

    # Artifact pack after successful use + lifecycle events.
    pack_dir = write_acceptance_artifact_pack(
        tmp_path / "artifact_pack",
        packet=packet,
        decision=decision,
        grant=grant,
        engine=engine,
    )
    assert (pack_dir / "acceptance_pack_manifest.json").exists()
    assert (pack_dir / "signed_grant.json").exists()
    assert (pack_dir / "verified_decision.json").exists()
    assert (pack_dir / "lifecycle_events.json").exists()
    assert (pack_dir / "pf_obligation.json").exists()
    assert (pack_dir / "pcs" / "release_manifest.json").exists()
    pack_manifest = json.loads(
        (pack_dir / "acceptance_pack_manifest.json").read_text(encoding="utf-8")
    )
    assert pack_manifest["grant_hash"] == grant["grant_hash"]
    assert "grant_used" in pack_manifest["lifecycle_event_types"]
    assert pack_manifest["artifact_hashes"]


def test_tampered_revoked_expired_grants_fail(tmp_path: Path) -> None:
    # Tampered signed grant in ledger.
    tamper_dir = tmp_path / "tamper"
    tamper_dir.mkdir()
    engine, packet, _decision, grant, _issuer = _issue_signed_grant(tamper_dir)
    action = _full_action(grant, packet)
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
    assert denied.allowed is False
    assert denied.code in {"grant_not_authenticated", "grant_schema_invalid"}

    # Revoked grant.
    revoke_dir = tmp_path / "revoke"
    revoke_dir.mkdir()
    engine, packet, _decision, grant, _issuer = _issue_signed_grant(revoke_dir)
    action = _full_action(grant, packet)
    engine.revoke_grant(grant["grant_id"], reason="acceptance-revoke")
    denied = engine.authorize_and_consume(grant["grant_id"], action, "after-revoke")
    assert denied.allowed is False
    assert denied.code == "grant_revoked"

    # Absolutely expired grant.
    expired_dir = tmp_path / "expired"
    expired_dir.mkdir()
    engine, packet, _decision, grant, _issuer = _issue_signed_grant(
        expired_dir,
        absolute_expiration="2020-01-01T00:00:00Z",
    )
    action = _full_action(grant, packet)
    denied = engine.preflight_authorize(grant["grant_id"], action)
    assert denied.allowed is False
    assert denied.code == "grant_expired"


def test_acceptance_pack_cli_helper(tmp_path: Path) -> None:
    """Ensure the optional pack writer is callable for CI/release scripts."""
    engine, packet, decision, grant, _issuer = _issue_signed_grant(tmp_path)
    action = _full_action(grant, packet)
    assert engine.authorize_and_consume(grant["grant_id"], action, "pack-use").allowed
    out = write_acceptance_artifact_pack(
        tmp_path / "pack",
        packet=packet,
        decision=decision,
        grant=grant,
        engine=engine,
    )
    pf = json.loads((out / "pf_obligation.json").read_text(encoding="utf-8"))
    assert pf["grant_id"] == grant["grant_id"]
    assert APPROVED_TOOL in pf["permitted_tools"]
    assert pf["constraints"]["requires_pf_core_trace"] is True
