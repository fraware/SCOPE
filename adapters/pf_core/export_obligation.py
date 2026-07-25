"""Export PF-Core runtime obligations from SCOPE grants."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema

from scope.hash import compute_hash, verify_hash
from scope.integration_versions import PF_CORE_VERSION

SIGNATURE_FIELDS = (
    "grant_signature",
    "signature_algorithm",
    "signed_payload_hash",
    "reviewer_public_key_ref",
)
_PF_HASH_FIELDS = frozenset({"obligation_hash", "pf_trace_hash"})


def export_pf_obligation(
    grant: dict[str, Any],
    *,
    pf_trace_id: str | None = None,
    action_chain_refs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Export a PF-Core obligation, round-tripping action_chain_id and pf_trace_ref.

    When ``action_chain_refs`` is supplied it must include ``action_chain_id``
    matching grant source (fail closed on mismatch).
    """
    auth = grant.get("authorization", {})
    constraints = grant.get("constraints", {})
    allowed = auth.get("allowed_tools", [])
    blocked = auth.get("blocked_tools", [])
    source = grant.get("source") or {}
    chain_id = source.get("action_chain_id")
    if action_chain_refs is not None:
        claimed = action_chain_refs.get("action_chain_id")
        if claimed is None:
            raise ValueError(
                "action_chain_refs provided but action_chain_id missing (fail closed)"
            )
        if chain_id is not None and str(claimed) != str(chain_id):
            raise ValueError(
                "action_chain_refs.action_chain_id mismatch vs grant source (fail closed)"
            )
        chain_id = claimed

    trace_id = pf_trace_id or grant.get("grant_id")
    result: dict[str, Any] = {
        "obligation_version": PF_CORE_VERSION,
        "grant_id": grant["grant_id"],
        "grant_hash": grant.get("grant_hash"),
        # Finalized grants freeze lists as tuples; export as JSON arrays.
        "permitted_tools": list(allowed) if isinstance(allowed, (list, tuple)) else [],
        "blocked_tools": list(blocked) if isinstance(blocked, (list, tuple)) else [],
        "approved_scope": auth.get("approved_scope"),
        "max_responsibility_level": auth.get("max_responsibility_level"),
        "constraints": {
            "single_use": constraints.get("single_use", False),
            "protocol_version": constraints.get("protocol_version"),
            "requires_pf_core_trace": constraints.get("requires_pf_core_trace", True),
        },
        "expiration": grant.get("expiration", {}),
        "verification_mode": "enforce_at_runtime",
        "pf_trace_id": trace_id,
    }
    if chain_id is not None:
        result["action_chain_id"] = chain_id
    if action_chain_refs:
        # Round-trip typed refs without inventing missing downstream ids.
        for key in (
            "packet_id",
            "packet_hash",
            "decision_id",
            "decision_hash",
            "akta_record_id",
            "akta_record_hash",
        ):
            if action_chain_refs.get(key) is not None:
                result.setdefault("action_chain_refs", {})
                result["action_chain_refs"][key] = action_chain_refs[key]
    for field in SIGNATURE_FIELDS:
        if grant.get(field):
            result[field] = grant[field]
    # Content hash for pf_trace_ref round-trip (hash fields excluded from digest).
    digest = compute_hash(result)
    result["obligation_hash"] = digest
    result["pf_trace_hash"] = digest
    return result


def validate_pf_export(
    obligation: dict[str, Any],
    grant: dict[str, Any],
    schema_path: str | Path | None = None,
    *,
    require_chain_refs: bool = False,
) -> None:
    if obligation.get("grant_hash") != grant.get("grant_hash"):
        raise ValueError("PF obligation grant_hash does not match source grant")
    if not verify_hash(grant, "grant_hash"):
        raise ValueError("Source grant hash is invalid (possible tampering)")
    from scope.grant_profiles import validate_grant_against_profile

    validate_grant_against_profile(dict(grant))

    grant_chain = (grant.get("source") or {}).get("action_chain_id")
    obl_chain = obligation.get("action_chain_id")
    if require_chain_refs or grant_chain is not None:
        if not obl_chain:
            raise ValueError(
                "PF obligation missing action_chain_id (fail closed when chain required)"
            )
        if grant_chain is not None and str(obl_chain) != str(grant_chain):
            raise ValueError("PF obligation action_chain_id mismatch vs grant")
    if require_chain_refs:
        if not obligation.get("pf_trace_id") or not obligation.get("pf_trace_hash"):
            raise ValueError(
                "PF export claimed but pf_trace_id/pf_trace_hash missing (fail closed)"
            )
        body = {k: v for k, v in obligation.items() if k not in _PF_HASH_FIELDS}
        expected = compute_hash(body)
        if obligation.get("obligation_hash") != expected:
            raise ValueError("PF obligation_hash mismatch (possible tampering)")
        if obligation.get("pf_trace_hash") != expected:
            raise ValueError("PF pf_trace_hash mismatch (possible tampering)")

    if schema_path:
        with Path(schema_path).open(encoding="utf-8") as fh:
            schema = json.load(fh)
        jsonschema.validate(instance=obligation, schema=schema)

