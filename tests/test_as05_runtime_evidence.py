"""SCOPE-AS-05: runtime evidence export, PF/PCS chain refs, OVK fakes."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapters.ovk import LocalFakeOVKChecker, invoke_conformance_hook
from adapters.pcs.export_artifact import export_pcs_artifact, validate_pcs_export
from adapters.pf_core.export_obligation import export_pf_obligation, validate_pf_export
from scope import ScopeEngine
from scope.errors import GrantValidationError
from scope.grant_finalizer import thaw_grant
from scope.grant_runtime import RuntimeActionContext
from scope.packet_finalizer import thaw_packet
from scope.runtime_evidence import (
    EVENT_REVOCATION_STATUS_OBSERVED,
    EVENT_RUNTIME_BLOCKED,
    EVENT_RUNTIME_CONSUME,
    EVENT_RUNTIME_PREFLIGHT,
    validate_claimed_export_refs,
)
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger
from scripts.reconstruct_pilot_chain import reconstruct_runtime_path
from tests.grant_hardening_helpers import (
    DEFAULT_TENANT,
    institutional_approval,
)
from tests.independence_helpers import independence_reviewer

EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"
SCHEMAS = ROOT / "schemas"
FIXTURES = ROOT / "tests" / "fixtures" / "runtime_evidence"


def _write_org_rbac(policy_dir: Path, reviewer_id: str = "r1") -> None:
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {
            "genomics_lab": {
                "tenant_id": DEFAULT_TENANT,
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


def _engine(
    tmp_path: Path,
    *,
    require_preflight: bool = False,
) -> tuple[ScopeEngine, Path, Path]:
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    issuer = Ed25519Signer(issuer_key)
    policy_dir = tmp_path / "policy"
    if policy_dir.exists():
        shutil.rmtree(policy_dir)
    shutil.copytree(POLICY, policy_dir)
    signer = Ed25519Signer(key)
    registry = {
        "version": "test-registry-v1",
        "reviewers": {
            "r1": {
                "public_key_ref": signer.public_key_ref(),
                "public_key_file": str(pub),
                "status": "active",
                "identity_assurance_floor": "IAL3",
                "tenant_id": DEFAULT_TENANT,
            }
        },
    }
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    _write_org_rbac(policy_dir)
    (policy_dir / "runtime_evidence_policy.yaml").write_text(
        yaml.safe_dump(
            {
                "version": "scope-runtime-evidence-policy-v1",
                "require_preflight_before_consume": require_preflight,
            }
        ),
        encoding="utf-8",
    )
    engine = ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id=DEFAULT_TENANT,
        ledger=SqliteScopeLedger(tmp_path / "ledger.sqlite", tenant_id=DEFAULT_TENANT),
        issuer_verifier=issuer,
        require_production_deps=False,
    )
    return engine, key, issuer_key


def _issue(engine: ScopeEngine, key: Path, issuer_key: Path):
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet, independence_reviewer("r1"), institutional_approval(engine)
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    grant = thaw_grant(engine.issue_grant(packet, signed, issuer_signer=Ed25519Signer(issuer_key)))
    return thaw_packet(packet), signed, grant


def _runtime_action(grant: dict, **overrides: object) -> RuntimeActionContext:
    env = dict(
        (grant.get("authorization") or {})
        .get("authorization_envelope", {})
        .get("environment")
        or {}
    )
    target = dict(
        (grant.get("authorization") or {})
        .get("authorization_envelope", {})
        .get("target")
        or {}
    )
    tools = list(
        (grant.get("authorization") or {}).get("allowed_tools")
        or (grant.get("authorization") or {})
        .get("authorization_envelope", {})
        .get("allowed_tools")
        or []
    )
    envelope = (grant.get("authorization") or {}).get("authorization_envelope") or {}
    data = {
        "requested_tool": tools[0] if tools else "protocol_editor.draft_change",
        "family": envelope.get("family") or "protocol",
        "operation": envelope.get("operation") or "draft",
        "target": target or {"type": "protocol", "protocol_id": "protocol-v3"},
        "environment": env,
        "responsibility_level": envelope.get("responsibility_ceiling")
        or "R4_methodological_modification",
        "protocol_version": (grant.get("constraints") or {}).get("protocol_version")
        or "protocol_v3",
        "evidence_state": (grant.get("constraints") or {}).get("evidence_state"),
        "tool_registry_hash": (grant.get("constraints") or {}).get(
            "tool_registry_version"
        ),
        "policy_manifest_hash": (grant.get("provenance") or {}).get(
            "authorization_manifest_hash"
        ),
        "control_evidence": {
            "requires_recording": True,
            "requires_pf_core_trace": True,
        },
        "scientific_action_type": (grant.get("authorization") or {}).get(
            "approved_actions", ["A5_protocol_modification"]
        )[0],
    }
    data.update(overrides)
    return RuntimeActionContext.from_dict(data)


def test_preflight_and_consume_emit_stable_subtypes(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    packet, _decision, grant = _issue(engine, key, issuer_key)
    action = _runtime_action(grant)
    pre = engine.preflight_authorize(grant["grant_id"], action)
    assert pre.allowed is True
    cons = engine.authorize_and_consume(grant["grant_id"], action, "idem-as05-1")
    assert cons.allowed is True and cons.consumed is True

    events = engine.ledger.events_for_grant(grant["grant_id"])
    types = [e["event_type"] for e in events]
    assert EVENT_REVOCATION_STATUS_OBSERVED in types
    assert EVENT_RUNTIME_PREFLIGHT in types
    assert EVENT_RUNTIME_CONSUME in types

    pre_ev = next(e for e in events if e["event_type"] == EVENT_RUNTIME_PREFLIGHT)
    meta = pre_ev["metadata"]
    assert meta["schema_version"] == "scope-runtime-evidence-v1"
    assert meta["action_chain_id"] == packet["action_chain_id"]
    assert meta["grant_id"] == grant["grant_id"]
    assert meta["grant_hash"] == grant["grant_hash"]
    assert meta["disposition"] == "allow"
    assert "remaining_authority" in meta

    cons_ev = next(e for e in events if e["event_type"] == EVENT_RUNTIME_CONSUME)
    cmeta = cons_ev["metadata"]
    assert cmeta["idempotency_key"] == "idem-as05-1"
    assert cmeta["atomic"] is True
    assert cmeta["remaining_authority"]["uses_consumed"] >= 1
    assert cons_ev.get("action_chain_id") == packet["action_chain_id"]


def test_consume_without_preflight_fails_when_policy_requires(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path, require_preflight=True)
    _packet, _decision, grant = _issue(engine, key, issuer_key)
    action = _runtime_action(grant)
    result = engine.authorize_and_consume(grant["grant_id"], action, "idem-no-pre")
    assert result.allowed is False
    assert result.code == "preflight_required"
    blocked = [
        e
        for e in engine.ledger.events_for_grant(grant["grant_id"])
        if e["event_type"] == EVENT_RUNTIME_BLOCKED
    ]
    assert blocked
    assert blocked[-1]["metadata"]["code"] == "preflight_required"


def test_consume_succeeds_after_preflight_when_policy_requires(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path, require_preflight=True)
    _packet, _decision, grant = _issue(engine, key, issuer_key)
    action = _runtime_action(grant)
    assert engine.preflight_authorize(grant["grant_id"], action).allowed is True
    result = engine.authorize_and_consume(grant["grant_id"], action, "idem-with-pre")
    assert result.allowed is True and result.consumed is True


def test_blocked_path_normalizes_to_runtime_blocked(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    _packet, _decision, grant = _issue(engine, key, issuer_key)
    action = _runtime_action(grant, requested_tool="robot_queue.submit")
    result = engine.preflight_authorize(grant["grant_id"], action)
    assert result.allowed is False
    blocked = [
        e
        for e in engine.ledger.events_for_grant(grant["grant_id"])
        if e["event_type"] == EVENT_RUNTIME_BLOCKED
    ]
    assert blocked
    assert blocked[-1]["metadata"]["disposition"] == "block"


def test_missing_pf_pcs_ref_when_export_claimed_fails_closed() -> None:
    with pytest.raises(GrantValidationError, match="fail closed"):
        validate_claimed_export_refs(
            export_claimed=True,
            pf_trace_ref=None,
            require_pf=True,
        )
    with pytest.raises(GrantValidationError, match="fail closed"):
        validate_claimed_export_refs(
            export_claimed=True,
            pcs_release_ref={"pcs_release_id": "x"},
            require_pcs=True,
        )


def test_pf_pcs_round_trip_chain_refs(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    packet, decision, grant = _issue(engine, key, issuer_key)
    refs = {
        "action_chain_id": packet["action_chain_id"],
        "packet_id": packet["packet_id"],
        "packet_hash": packet["packet_hash"],
        "decision_id": decision["decision_id"],
        "decision_hash": decision["decision_hash"],
        "grant_id": grant["grant_id"],
        "grant_hash": grant["grant_hash"],
    }
    pf = export_pf_obligation(grant, action_chain_refs=refs)
    assert pf["action_chain_id"] == packet["action_chain_id"]
    assert pf["pf_trace_id"]
    assert pf["pf_trace_hash"].startswith("sha256:")
    validate_pf_export(
        pf, grant, SCHEMAS / "pf_scope_obligation.schema.json", require_chain_refs=True
    )

    out = export_pcs_artifact(
        packet, decision, grant, tmp_path / "pcs", action_chain_refs=refs
    )
    manifest = json.loads((out / "release_manifest.json").read_text(encoding="utf-8"))
    assert manifest["action_chain_id"] == packet["action_chain_id"]
    assert manifest["pcs_release_id"]
    assert manifest["pcs_release_hash"].startswith("sha256:")
    assert manifest["pf_trace_ref"]["pf_trace_id"]
    validate_pcs_export(
        out, SCHEMAS / "pcs_scope_artifact.schema.json", require_chain_refs=True
    )


def test_pf_pcs_mismatch_chain_fails_closed(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    packet, _decision, grant = _issue(engine, key, issuer_key)
    bad_refs = {
        "action_chain_id": "11111111-1111-4111-8111-111111111111",
    }
    if bad_refs["action_chain_id"] == packet["action_chain_id"]:
        bad_refs["action_chain_id"] = "22222222-2222-4222-8222-222222222222"
    with pytest.raises(ValueError, match="mismatch"):
        export_pf_obligation(grant, action_chain_refs=bad_refs)


def test_ovk_local_fake_conformance_hook(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    _packet, _decision, grant = _issue(engine, key, issuer_key)
    pf = export_pf_obligation(grant)
    result = invoke_conformance_hook(pf, checker=LocalFakeOVKChecker(accept=True))
    assert result["accepted"] is True
    assert result["checker"] == "local_fake_ovk"
    with pytest.raises(GrantValidationError):
        invoke_conformance_hook(pf, checker=LocalFakeOVKChecker(accept=False))


def test_offline_conformance_fixtures_validate() -> None:
    schema = json.loads(
        (SCHEMAS / "runtime_evidence_event.schema.json").read_text(encoding="utf-8")
    )
    for name in (
        "valid_runtime_preflight.json",
        "valid_runtime_consume.json",
        "valid_runtime_blocked.json",
        "valid_revocation_status_observed.json",
    ):
        payload = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
        jsonschema.validate(instance=payload, schema=schema)

    # AKTA / PF / PCS offline shape fixtures
    pf = json.loads((FIXTURES / "pf_obligation_conformance.json").read_text(encoding="utf-8"))
    pcs = json.loads((FIXTURES / "pcs_manifest_conformance.json").read_text(encoding="utf-8"))
    akta = json.loads((FIXTURES / "akta_record_conformance.json").read_text(encoding="utf-8"))
    jsonschema.validate(
        instance=pf,
        schema=json.loads((SCHEMAS / "pf_scope_obligation.schema.json").read_text()),
    )
    jsonschema.validate(
        instance=pcs,
        schema=json.loads((SCHEMAS / "pcs_scope_artifact.schema.json").read_text()),
    )
    assert akta.get("record_id") or akta.get("akta_record_id")


def test_reconstruct_runtime_path_from_fixture(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    packet, decision, grant = _issue(engine, key, issuer_key)
    action = _runtime_action(grant)
    engine.preflight_authorize(grant["grant_id"], action)
    engine.authorize_and_consume(grant["grant_id"], action, "idem-recon-1")
    refs = {"action_chain_id": packet["action_chain_id"]}
    pf = export_pf_obligation(grant, action_chain_refs=refs)
    out = tmp_path / "scenario"
    out.mkdir()
    events = [
        e
        for e in engine.ledger.events()
        if e.get("grant_id") == grant["grant_id"]
        or e.get("event_type")
        in {
            EVENT_RUNTIME_PREFLIGHT,
            EVENT_RUNTIME_CONSUME,
            EVENT_REVOCATION_STATUS_OBSERVED,
        }
    ]
    (out / "scope_events.jsonl").write_text(
        "\n".join(json.dumps(e, sort_keys=True) for e in events) + "\n",
        encoding="utf-8",
    )
    (out / "pf_obligation.json").write_text(
        json.dumps(pf, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    pcs_dir = export_pcs_artifact(
        packet, decision, grant, out / "pcs_bundle", action_chain_refs=refs
    )
    shutil.copy(pcs_dir / "release_manifest.json", out / "release_manifest.json")
    (out / "manifest.json").write_text(
        json.dumps({"scope_version": "2.2.0", "artifacts": []}), encoding="utf-8"
    )
    steps = reconstruct_runtime_path(out)
    assert any("preflight" in s for s in steps)
    assert any("consume" in s for s in steps)
    assert any("export refs" in s for s in steps)


def test_record_runtime_violation_emits_runtime_blocked(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    _packet, _decision, grant = _issue(engine, key, issuer_key)
    event = engine.record_runtime_violation(
        grant["grant_id"],
        tool="robot.submit",
        reason="Out of scope",
        grant=grant,
    )
    assert event["event_type"] == EVENT_RUNTIME_BLOCKED
    report = engine.quality_report()
    assert report["metrics"]["runtime_violation_outcome_count"] >= 1
