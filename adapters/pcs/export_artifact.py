"""Export PCS-compatible release artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema

from adapters.pf_core.export_obligation import export_pf_obligation
from scope.hash import compute_hash, verify_hash
from scope.integration_versions import PCS_MANIFEST_VERSION

_PCS_HASH_FIELDS = frozenset({"manifest_hash", "pcs_release_hash"})

def export_pcs_artifact(
    packet: dict[str, Any],
    decision: dict[str, Any],
    grant: dict[str, Any],
    out_dir: str | Path,
    *,
    ledger_events: list[dict[str, Any]] | None = None,
    quality_warnings: list[dict[str, str]] | None = None,
    registry_version: str | None = None,
    registry_hash: str | None = None,
    action_chain_refs: dict[str, Any] | None = None,
    pcs_release_id: str | None = None,
) -> Path:
    """
    Export a PCS bundle, round-tripping action_chain_id and pcs_release_ref.

    Fail closed when ``action_chain_refs`` is supplied without ``action_chain_id``,
    or when chain ids across packet/decision/grant disagree.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    chain_id = _resolve_action_chain_id(packet, decision, grant, action_chain_refs)
    refs = dict(action_chain_refs or {})
    if chain_id is not None:
        refs.setdefault("action_chain_id", chain_id)
        refs.setdefault("packet_id", packet.get("packet_id"))
        refs.setdefault("packet_hash", packet.get("packet_hash"))
        refs.setdefault("decision_id", decision.get("decision_id"))
        refs.setdefault("decision_hash", decision.get("decision_hash"))
        refs.setdefault("grant_id", grant.get("grant_id"))
        refs.setdefault("grant_hash", grant.get("grant_hash"))

    pf = export_pf_obligation(grant, action_chain_refs=refs or None)
    artifacts = {
        "scope_packet.json": packet,
        "scope_decision.json": decision,
        "scope_grant.json": grant,
        "pf_obligation.json": pf,
    }
    for name, data in artifacts.items():
        with (out / name).open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")

    release_id = pcs_release_id or grant.get("grant_id")
    manifest: dict[str, Any] = {
        "manifest_version": PCS_MANIFEST_VERSION,
        "artifacts": list(artifacts.keys()),
        "hashes": {name: compute_hash(data) for name, data in artifacts.items()},
        "source": {
            "akta_record_id": packet["source"]["akta_record_id"],
            "packet_id": packet["packet_id"],
            "decision_id": decision["decision_id"],
            "grant_id": grant["grant_id"],
        },
        "pcs_release_id": release_id,
    }
    if chain_id is not None:
        manifest["action_chain_id"] = chain_id
        manifest["source"]["action_chain_id"] = chain_id
    if refs:
        manifest["action_chain_refs"] = {
            k: v for k, v in refs.items() if v is not None
        }
    if ledger_events:
        manifest["ledger_excerpt"] = ledger_events
    if quality_warnings:
        manifest["quality_warnings"] = quality_warnings
    for field in ("decision_signature", "grant_signature"):
        if decision.get(field):
            manifest["decision_signature"] = decision[field]
        if grant.get(field):
            manifest["grant_signature"] = grant[field]
    for field in ("reviewer_public_key_ref", "signature_algorithm", "signed_payload_hash"):
        if decision.get(field):
            manifest[field] = decision[field]
        elif grant.get(field):
            manifest[field] = grant[field]
    if registry_version:
        manifest["registry_version"] = registry_version
    if registry_hash:
        manifest["registry_hash"] = registry_hash
    trust_root = (grant.get("provenance") or {}).get("scope_trust_root_hash") or (
        decision.get("provenance") or {}
    ).get("scope_trust_root_hash")
    if not trust_root:
        raise ValueError("Missing scope_trust_root_hash in decision/grant provenance")
    manifest["scope_trust_root_hash"] = trust_root

    # Round-trip PF refs before hashing so digests cover the refs.
    manifest["pf_trace_ref"] = {
        "pf_trace_id": pf.get("pf_trace_id"),
        "pf_trace_hash": pf.get("pf_trace_hash") or pf.get("obligation_hash"),
    }
    digest = compute_hash(manifest)
    manifest["manifest_hash"] = digest
    manifest["pcs_release_hash"] = digest

    with (out / "release_manifest.json").open("w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return out

def _resolve_action_chain_id(
    packet: dict[str, Any],
    decision: dict[str, Any],
    grant: dict[str, Any],
    action_chain_refs: dict[str, Any] | None,
) -> str | None:
    candidates = [
        packet.get("action_chain_id"),
        decision.get("action_chain_id"),
        (decision.get("source") or {}).get("action_chain_id"),
        (grant.get("source") or {}).get("action_chain_id"),
    ]
    if action_chain_refs is not None:
        claimed = action_chain_refs.get("action_chain_id")
        if claimed is None:
            raise ValueError(
                "action_chain_refs provided but action_chain_id missing (fail closed)"
            )
        candidates.append(claimed)
    present = [str(c) for c in candidates if c is not None]
    if not present:
        return None
    if len(set(present)) > 1:
        raise ValueError(
            "action_chain_id mismatch across packet/decision/grant/refs (fail closed)"
        )
    return present[0]

def validate_pcs_export(
    out_dir: str | Path,
    schema_path: str | Path | None = None,
    *,
    require_chain_refs: bool = False,
) -> None:
    out = Path(out_dir)
    manifest_path = out / "release_manifest.json"
    if not manifest_path.exists():
        raise ValueError("Missing release_manifest.json")

    with manifest_path.open(encoding="utf-8") as fh:
        manifest = json.load(fh)

    for name in manifest.get("artifacts", []):
        path = out / name
        if not path.exists():
            raise ValueError(f"Missing artifact file: {name}")
        with path.open(encoding="utf-8") as fh:
            data = json.load(fh)
        expected = manifest.get("hashes", {}).get(name)
        actual = compute_hash(data)
        if expected != actual:
            raise ValueError(f"Hash mismatch for {name}: possible tampering")

    grant_path = out / "scope_grant.json"
    if grant_path.exists():
        with grant_path.open(encoding="utf-8") as fh:
            grant = json.load(fh)
        if not verify_hash(grant, "grant_hash"):
            raise ValueError("Grant hash invalid: possible tampering")
        from scope.grant_profiles import validate_grant_against_profile

        validate_grant_against_profile(grant)
        grant_chain = (grant.get("source") or {}).get("action_chain_id")
        man_chain = manifest.get("action_chain_id") or (manifest.get("source") or {}).get(
            "action_chain_id"
        )
        if require_chain_refs or grant_chain is not None:
            if not man_chain:
                raise ValueError(
                    "PCS manifest missing action_chain_id (fail closed when chain required)"
                )
            if grant_chain is not None and str(man_chain) != str(grant_chain):
                raise ValueError("PCS manifest action_chain_id mismatch vs grant")
        if require_chain_refs:
            if not manifest.get("pcs_release_id") or not manifest.get("pcs_release_hash"):
                raise ValueError(
                    "PCS export claimed but pcs_release_id/pcs_release_hash missing "
                    "(fail closed)"
                )
            pf_ref = manifest.get("pf_trace_ref")
            if not isinstance(pf_ref, dict) or not pf_ref.get("pf_trace_id") or not pf_ref.get(
                "pf_trace_hash"
            ):
                raise ValueError(
                    "PCS export claimed but pf_trace_ref missing (fail closed)"
                )

    if schema_path:
        with Path(schema_path).open(encoding="utf-8") as fh:
            schema = json.load(fh)
        jsonschema.validate(instance=manifest, schema=schema)
