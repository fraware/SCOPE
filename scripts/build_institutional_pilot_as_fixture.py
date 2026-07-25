#!/usr/bin/env python3
"""Build the SCOPE-AS-08 full-stack institutional pilot reconstruction fixture.

Deterministic Ed25519 seeds (fixture-only; not production keys). Regenerates
artifacts under examples/institutional_pilot_as/ covering:

  packet freeze -> independence -> mode 5 grant -> preflight/consume
  -> PF/PCS export -> outcome link (+ reflection)

Usage:
  python scripts/build_institutional_pilot_as_fixture.py
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)

from adapters.pcs.export_artifact import export_pcs_artifact  # noqa: E402
from adapters.pf_core.export_obligation import export_pf_obligation  # noqa: E402
from scope import ScopeEngine  # noqa: E402
from scope.akta_review import AKTA_REVIEW_CONTRACT_VERSION  # noqa: E402
from scope.grant_finalizer import thaw_grant  # noqa: E402
from scope.grant_runtime import RuntimeActionContext  # noqa: E402
from scope.packet_finalizer import thaw_packet  # noqa: E402
from scope.signing import Ed25519Signer  # noqa: E402
from scope.sqlite_ledger import SqliteScopeLedger  # noqa: E402
from tests.grant_hardening_helpers import (  # noqa: E402
    DEFAULT_INSTITUTION,
    DEFAULT_PROJECT,
    DEFAULT_TENANT,
    institutional_approval,
)
from tests.independence_helpers import independence_reviewer  # noqa: E402

OUT = ROOT / "examples" / "institutional_pilot_as"
EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"

# Fixture-only seeds — never use in production.
REVIEWER_SEED = bytes.fromhex("a1" * 32)
ISSUER_SEED = bytes.fromhex("b2" * 32)


def _write_pem_from_seed(seed: bytes, private_path: Path, public_path: Path) -> str:
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_key = private_key.public_key()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_path.write_bytes(private_pem)
    public_path.write_bytes(public_pem)
    digest = hashlib.sha256(
        json.dumps(
            {"public_key_pem": public_pem.decode("ascii")},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return f"sha256:{digest}"


def _file_sha256(path: Path) -> str:
    data = path.read_bytes()
    if path.suffix.lower() == ".json":
        data = data.replace(b"\r\n", b"\n")
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _dump(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _runtime_action(grant: dict[str, Any]) -> RuntimeActionContext:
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
    return RuntimeActionContext.from_dict(
        {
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
    )


def build(out: Path = OUT) -> Path:
    if out.exists():
        for child in out.iterdir():
            if child.name == "README.md":
                continue
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()
    out.mkdir(parents=True, exist_ok=True)
    work = out / "_build"
    work.mkdir(exist_ok=True)

    reviewer_key = work / "reviewer.pem"
    reviewer_pub = work / "reviewer.pub"
    issuer_key = work / "issuer.pem"
    issuer_pub = work / "issuer.pub"
    _write_pem_from_seed(REVIEWER_SEED, reviewer_key, reviewer_pub)
    _write_pem_from_seed(ISSUER_SEED, issuer_key, issuer_pub)

    # Public keys only under fixture (private keys stay ephemeral for regen).
    keys_dir = out / "keys"
    keys_dir.mkdir(exist_ok=True)
    shutil.copy(reviewer_pub, keys_dir / "reviewer.pub")
    shutil.copy(issuer_pub, keys_dir / "issuer.pub")
    (keys_dir / "SEEDS.md").write_text(
        "# Fixture-only key seeds\n\n"
        "Private keys are regenerated by `scripts/build_institutional_pilot_as_fixture.py` "
        "from fixed seeds (never production):\n\n"
        "- reviewer: hex `a1` repeated 32 bytes\n"
        "- issuer: hex `b2` repeated 32 bytes\n",
        encoding="utf-8",
    )

    policy_dir = work / "policy"
    shutil.copytree(POLICY, policy_dir)
    signer = Ed25519Signer(reviewer_key, public_key_path=reviewer_pub)
    registry = {
        "version": "institutional-pilot-as-registry-v1",
        "reviewers": {
            "r1": {
                "public_key_ref": signer.public_key_ref(),
                "public_key_file": str(reviewer_pub),
                "status": "active",
                "identity_assurance_floor": "IAL3",
                "tenant_id": DEFAULT_TENANT,
            }
        },
    }
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {
            "genomics_lab": {
                "tenant_id": DEFAULT_TENANT,
                "members": {"r1": {"roles": ["protocol_owner"]}},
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
    (policy_dir / "runtime_evidence_policy.yaml").write_text(
        yaml.safe_dump(
            {
                "version": "scope-runtime-evidence-policy-v1",
                "require_preflight_before_consume": True,
            }
        ),
        encoding="utf-8",
    )

    issuer = Ed25519Signer(issuer_key, public_key_path=issuer_pub)
    engine = ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id=DEFAULT_TENANT,
        ledger=SqliteScopeLedger(work / "ledger.sqlite", tenant_id=DEFAULT_TENANT),
        issuer_verifier=issuer,
        require_production_deps=False,
    )

    # 1) Frozen packet (mode 5)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    packet_plain = thaw_packet(packet)

    # 2) Independence decision + sign
    decision = engine.submit_decision(
        packet,
        independence_reviewer("r1"),
        institutional_approval(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(reviewer_key))

    # 3) Mode 5 institutional grant
    grant = thaw_grant(
        engine.issue_grant(packet, signed, issuer_signer=Ed25519Signer(issuer_key))
    )

    # 4) Preflight + consume
    action = _runtime_action(grant)
    pre = engine.preflight_authorize(grant["grant_id"], action)
    if not pre.allowed:
        raise RuntimeError(f"preflight blocked: {pre.code} {pre.reason}")
    cons = engine.authorize_and_consume(grant["grant_id"], action, "idem-as08-pilot-1")
    if not cons.allowed or not cons.consumed:
        raise RuntimeError(f"consume blocked: {cons.code} {cons.reason}")

    # 5) PF / PCS with chain refs
    refs = {
        "action_chain_id": packet_plain["action_chain_id"],
        "packet_id": packet_plain["packet_id"],
        "packet_hash": packet_plain["packet_hash"],
        "decision_id": signed["decision_id"],
        "decision_hash": signed["decision_hash"],
        "grant_id": grant["grant_id"],
        "grant_hash": grant["grant_hash"],
    }
    pf = export_pf_obligation(grant, action_chain_refs=refs)
    pcs_dir = export_pcs_artifact(
        packet_plain, signed, grant, work / "pcs_bundle", action_chain_refs=refs
    )

    # 6) Outcome link + reflection (append-only)
    link = engine.append_outcome_link(
        signed,
        outcome_class="execution_succeeded",
        grant=grant,
        execution_run_id="run-as08-pilot-1",
        calibration_refs={
            "calibration_set_id": "institutional-pilot-as-cal-v1",
            "calibration_label": "ok",
            "label_source": "operator",
        },
    )
    reflection = engine.append_reviewer_reflection(
        signed,
        {
            "summary": "Bounded grant matched intended draft scope.",
            "would_decide_differently": False,
        },
    )

    # Persist artifacts (strip internal freeze markers from outcome result)
    link_out = {k: v for k, v in link.items() if not str(k).startswith("_")}
    reflection_out = {k: v for k, v in reflection.items() if not str(k).startswith("_")}

    _dump(out / "scope_review_packet.json", packet_plain)
    _dump(out / "scope_decision.json", signed)
    _dump(out / "scope_grant.json", grant)
    _dump(out / "pf_obligation.json", pf)
    shutil.copy(pcs_dir / "release_manifest.json", out / "release_manifest.json")
    _dump(out / "outcome_link.json", link_out)
    _dump(out / "reviewer_reflection.json", reflection_out)
    shutil.copy(EX / "akta_record.json", out / "akta_record.json")
    shutil.copy(EX / "review_trigger.json", out / "review_trigger.json")

    events = list(engine.ledger.events())
    (out / "scope_events.jsonl").write_text(
        "\n".join(json.dumps(e, sort_keys=True) for e in events) + "\n",
        encoding="utf-8",
    )

    auth = grant.get("authorization") or {}
    provenance = grant.get("provenance") or {}
    summary = {
        "status": "completed",
        "packet_path": "examples/institutional_pilot_as/scope_review_packet.json",
        "decision_path": "examples/institutional_pilot_as/scope_decision.json",
        "grant_path": "examples/institutional_pilot_as/scope_grant.json",
        "packet_id": packet_plain["packet_id"],
        "decision_id": signed["decision_id"],
        "grant_id": grant["grant_id"],
        "approved_scope": auth.get("approved_scope", "protocol_draft"),
        "requested_scope": packet_plain.get("review_request", {}).get("requested_scope"),
        "allowed_tools": list(auth.get("allowed_tools") or []),
        "blocked_tools": list(auth.get("blocked_tools") or []),
        "decision_type": signed["decision"]["type"],
        "adapter_contract_version": AKTA_REVIEW_CONTRACT_VERSION,
        "identity_assurance_level": provenance.get("identity_assurance_level", "IAL3"),
        "signing_assurance_level": provenance.get("signing_assurance_level", "SAL1"),
        "production_mode": False,
        "scope_trust_root_hash": provenance.get("scope_trust_root_hash"),
        "action_chain_id": packet_plain["action_chain_id"],
        "review_mode": packet_plain.get("review_mode"),
        "environment": {
            "tenant_id": DEFAULT_TENANT,
            "project_id": DEFAULT_PROJECT,
            "institution_id": DEFAULT_INSTITUTION,
        },
    }
    _dump(out / "summary.json", summary)

    acceptance = {
        "immutable_packet_per_review": "AS-01",
        "reviewer_independence_evidence": "AS-02",
        "shadow_cannot_authorize": "AS-03",
        "grants_bound_to_approved_action": "AS-04",
        "runtime_reconstructable": "AS-05",
        "outcomes_append_only": "AS-06",
        "metrics_without_scientific_truth_claims": "AS-07",
        "pilot_release_and_reconstruction": "AS-08",
    }
    _dump(out / "acceptance_mapping.json", acceptance)

    artifact_entries = [
        {"path": "scope_review_packet.json", "schema": "scope_packet.schema.json"},
        {"path": "scope_decision.json", "schema": "scope_decision.schema.json"},
        {"path": "scope_grant.json", "schema": "scope_grant.schema.json"},
        {"path": "summary.json", "schema": "scope_akta_review_summary.schema.json"},
        {"path": "pf_obligation.json", "schema": "pf_scope_obligation.schema.json"},
        {"path": "release_manifest.json", "schema": "pcs_scope_artifact.schema.json"},
        {"path": "outcome_link.json", "schema": "scope_outcome_link.schema.json"},
        {
            "path": "reviewer_reflection.json",
            "schema": "scope_reviewer_reflection.schema.json",
        },
        {"path": "scope_events.jsonl"},
        {"path": "akta_record.json"},
        {"path": "review_trigger.json"},
        {"path": "acceptance_mapping.json"},
    ]
    manifest = {
        "scenario": "institutional_pilot_as",
        "scope_version": "2.2.0",
        "release_profile": "institutional_pilot_as08",
        "policy_version": "scope-core-v1.0",
        "akta_review_contract_version": AKTA_REVIEW_CONTRACT_VERSION,
        "review_mode": "bounded_execution_grant",
        "stack": [
            "packet_freeze",
            "independence",
            "mode_5_grant",
            "preflight_consume",
            "pf_pcs",
            "outcome_link",
        ],
        "artifacts": artifact_entries,
        "external_not_in_fixture": [
            "live_idp",
            "live_worm_object_lock",
            "live_remote_ledger",
        ],
    }
    _dump(out / "manifest.json", manifest)

    checksum_targets = [
        "scope_review_packet.json",
        "scope_decision.json",
        "scope_grant.json",
        "summary.json",
        "pf_obligation.json",
        "release_manifest.json",
        "outcome_link.json",
        "reviewer_reflection.json",
        "scope_events.jsonl",
        "acceptance_mapping.json",
        "manifest.json",
    ]
    expected = {
        "summary": {
            "status": "completed",
            "adapter_contract_version": AKTA_REVIEW_CONTRACT_VERSION,
            "approved_scope": summary["approved_scope"],
            "review_mode": "bounded_execution_grant",
        },
        "stack_required": manifest["stack"],
        "checksums": {name: _file_sha256(out / name) for name in checksum_targets},
        "forbidden_files": [],
        "acceptance_mapping": acceptance,
    }
    # Recompute expected after writing it is awkward for checksum of itself —
    # checksums exclude expected_verification.json (verified separately).
    _dump(out / "expected_verification.json", expected)

    # Keep expected_verification out of checksum map (same as examples/pilot).
    ledger = getattr(engine, "ledger", None)
    if ledger is not None and hasattr(ledger, "close"):
        ledger.close()
    del engine
    shutil.rmtree(work, ignore_errors=True)
    return out


def main() -> int:
    path = build()
    print(f"Built institutional AS-08 fixture at {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
