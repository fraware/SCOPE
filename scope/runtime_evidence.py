"""Runtime evidence export and audit events (SCOPE-AS-05).

Stable ledger subtypes reconstruct preflight → consume → PF/PCS export.
Fail closed when policy requires preflight evidence or when an export claims
PF/PCS refs that are absent or digest-mismatched.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

from scope.errors import GrantValidationError
from scope.hash import compute_hash
from scope.runtime_event_types import (
    EVENT_REVOCATION_STATUS_OBSERVED,
    EVENT_RUNTIME_BLOCKED,
    EVENT_RUNTIME_CONSUME,
    EVENT_RUNTIME_PREFLIGHT,
    GRANT_USE_EVENT_TYPES,
    RUNTIME_BLOCKED_EVENT_TYPES,
    is_grant_use_event,
    is_runtime_blocked_event,
)

RUNTIME_EVIDENCE_SCHEMA_VERSION = "scope-runtime-evidence-v1"

_SHA256_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

__all__ = [
    "EVENT_REVOCATION_STATUS_OBSERVED",
    "EVENT_RUNTIME_BLOCKED",
    "EVENT_RUNTIME_CONSUME",
    "EVENT_RUNTIME_PREFLIGHT",
    "GRANT_USE_EVENT_TYPES",
    "RUNTIME_BLOCKED_EVENT_TYPES",
    "RUNTIME_EVIDENCE_SCHEMA_VERSION",
    "assert_export_refs_consistent",
    "build_remaining_authority",
    "chain_ref_fields",
    "is_grant_use_event",
    "is_runtime_blocked_event",
    "load_runtime_evidence_policy",
    "normalize_blocked_event_type",
    "pf_trace_ref_from_obligation",
    "pcs_release_ref_from_manifest",
    "preflight_evidence_present",
    "require_preflight_before_consume",
    "runtime_blocked_payload",
    "runtime_consume_payload",
    "runtime_preflight_payload",
    "revocation_status_observed_payload",
    "validate_claimed_export_refs",
]



def normalize_blocked_event_type(event_type: str | None) -> str:
    """Map legacy violation aliases to the canonical runtime_blocked subtype."""
    if event_type in RUNTIME_BLOCKED_EVENT_TYPES:
        return EVENT_RUNTIME_BLOCKED
    return EVENT_RUNTIME_BLOCKED


def load_runtime_evidence_policy(policy_dir: str | Path | None) -> dict[str, Any]:
    """Load optional runtime evidence policy; defaults fail open on preflight gate."""
    defaults: dict[str, Any] = {
        "version": "scope-runtime-evidence-policy-v1",
        "require_preflight_before_consume": False,
    }
    if policy_dir is None:
        return defaults
    path = Path(policy_dir) / "runtime_evidence_policy.yaml"
    if not path.is_file():
        return defaults
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, Mapping):
        raise GrantValidationError("runtime_evidence_policy.yaml must be a mapping")
    out = dict(defaults)
    out.update(dict(data))
    out["require_preflight_before_consume"] = bool(
        out.get("require_preflight_before_consume")
    )
    return out


def require_preflight_before_consume(policy_dir: str | Path | None) -> bool:
    return bool(
        load_runtime_evidence_policy(policy_dir).get("require_preflight_before_consume")
    )


def chain_ref_fields(
    grant: Mapping[str, Any] | None,
    *,
    pf_trace_ref: Mapping[str, Any] | None = None,
    pcs_release_ref: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Always-present chain identity fields for runtime evidence payloads."""
    source = (grant or {}).get("source") or {}
    chain_id = source.get("action_chain_id")
    grant_id = (grant or {}).get("grant_id")
    grant_hash = (grant or {}).get("grant_hash")
    fields: dict[str, Any] = {
        "action_chain_id": chain_id,
        "grant_id": grant_id,
        "grant_hash": grant_hash,
        "pf_trace_ref": dict(pf_trace_ref) if pf_trace_ref else None,
        "pcs_release_ref": dict(pcs_release_ref) if pcs_release_ref else None,
    }
    return fields


def build_remaining_authority(
    grant: Mapping[str, Any],
    *,
    uses_consumed: int,
    allowed: bool,
    ledger_status: str | None = None,
) -> dict[str, Any]:
    """Authority remaining after a preflight or consume observation."""
    from scope.ledger_status import maximum_uses_from_grant

    max_uses = maximum_uses_from_grant(grant)
    single_use = bool((grant.get("constraints") or {}).get("single_use"))
    card = (
        (grant.get("authorization") or {})
        .get("authorization_envelope", {})
        .get("cardinality", {})
        or {}
    )
    if max_uses is None and (
        single_use or str(card.get("mode") or "") == "single"
    ):
        max_uses = 1
        single_use = True
    remaining: int | None
    if max_uses is None:
        remaining = None
    else:
        remaining = max(0, int(max_uses) - int(uses_consumed))
    status = ledger_status
    if status is None:
        if not allowed:
            status = "blocked"
        elif max_uses is not None and uses_consumed >= int(max_uses):
            status = "exhausted"
        else:
            status = "active"
    return {
        "uses_consumed": int(uses_consumed),
        "maximum_uses": max_uses,
        "remaining_uses": remaining,
        "single_use": single_use,
        "status": status,
    }


def _base_payload(
    *,
    subtype: str,
    grant: Mapping[str, Any],
    disposition: str,
    code: str | None,
    reason: str | None,
    requested_tool: str | None,
    action_hash: str | None,
    remaining_authority: Mapping[str, Any],
    pf_trace_ref: Mapping[str, Any] | None = None,
    pcs_release_ref: Mapping[str, Any] | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": RUNTIME_EVIDENCE_SCHEMA_VERSION,
        "evidence_subtype": subtype,
        **chain_ref_fields(
            grant, pf_trace_ref=pf_trace_ref, pcs_release_ref=pcs_release_ref
        ),
        "disposition": disposition,
        "code": code,
        "reason": reason,
        "requested_tool": requested_tool,
        "action_hash": action_hash,
        "remaining_authority": dict(remaining_authority),
    }
    if extra:
        payload.update(dict(extra))
    return payload


def runtime_preflight_payload(
    grant: Mapping[str, Any],
    *,
    allowed: bool,
    code: str | None,
    reason: str | None,
    requested_tool: str | None,
    action_hash: str | None,
    uses_consumed: int,
    pf_trace_ref: Mapping[str, Any] | None = None,
    pcs_release_ref: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return _base_payload(
        subtype=EVENT_RUNTIME_PREFLIGHT,
        grant=grant,
        disposition="allow" if allowed else "block",
        code=code,
        reason=reason,
        requested_tool=requested_tool,
        action_hash=action_hash,
        remaining_authority=build_remaining_authority(
            grant, uses_consumed=uses_consumed, allowed=allowed
        ),
        pf_trace_ref=pf_trace_ref,
        pcs_release_ref=pcs_release_ref,
    )


def runtime_consume_payload(
    grant: Mapping[str, Any],
    *,
    allowed: bool,
    code: str | None,
    reason: str | None,
    requested_tool: str | None,
    action_hash: str | None,
    idempotency_key: str,
    uses_consumed: int,
    idempotent_replay: bool = False,
    pf_trace_ref: Mapping[str, Any] | None = None,
    pcs_release_ref: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not idempotency_key or not str(idempotency_key).strip():
        raise GrantValidationError("runtime_consume requires idempotency_key")
    return _base_payload(
        subtype=EVENT_RUNTIME_CONSUME,
        grant=grant,
        disposition="allow" if allowed else "block",
        code=code,
        reason=reason,
        requested_tool=requested_tool,
        action_hash=action_hash,
        remaining_authority=build_remaining_authority(
            grant, uses_consumed=uses_consumed, allowed=allowed
        ),
        pf_trace_ref=pf_trace_ref,
        pcs_release_ref=pcs_release_ref,
        extra={
            "idempotency_key": str(idempotency_key),
            "idempotent_replay": bool(idempotent_replay),
            "atomic": True,
        },
    )


def runtime_blocked_payload(
    grant: Mapping[str, Any] | None,
    *,
    code: str | None,
    reason: str | None,
    requested_tool: str | None,
    action_hash: str | None = None,
    uses_consumed: int = 0,
    legacy_event_type: str | None = None,
    pf_trace_ref: Mapping[str, Any] | None = None,
    pcs_release_ref: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    g = grant or {}
    payload = _base_payload(
        subtype=EVENT_RUNTIME_BLOCKED,
        grant=g,
        disposition="block",
        code=code,
        reason=reason,
        requested_tool=requested_tool,
        action_hash=action_hash,
        remaining_authority=build_remaining_authority(
            g, uses_consumed=uses_consumed, allowed=False
        )
        if g
        else {
            "uses_consumed": int(uses_consumed),
            "maximum_uses": None,
            "remaining_uses": None,
            "single_use": False,
            "status": "blocked",
        },
        pf_trace_ref=pf_trace_ref,
        pcs_release_ref=pcs_release_ref,
        extra={
            "normalized_from": legacy_event_type,
            "confirmed": True,
        },
    )
    return payload


def revocation_status_observed_payload(
    grant: Mapping[str, Any],
    *,
    revoked: bool,
    superseded: bool,
    expired: bool,
    checked_at: str,
    absolute_expiration: str | None,
    reason: str | None = None,
    pf_trace_ref: Mapping[str, Any] | None = None,
    pcs_release_ref: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    fields = chain_ref_fields(
        grant, pf_trace_ref=pf_trace_ref, pcs_release_ref=pcs_release_ref
    )
    return {
        "schema_version": RUNTIME_EVIDENCE_SCHEMA_VERSION,
        "evidence_subtype": EVENT_REVOCATION_STATUS_OBSERVED,
        **fields,
        "checked_at": checked_at,
        "revoked": bool(revoked),
        "superseded": bool(superseded),
        "expired": bool(expired),
        "absolute_expiration": absolute_expiration,
        "reason": reason,
    }


def preflight_evidence_present(
    events: Sequence[Mapping[str, Any]],
    *,
    grant_id: str,
    action_hash: str,
) -> bool:
    """True when an allowed runtime_preflight exists for grant + action_hash."""
    for event in events:
        if event.get("event_type") != EVENT_RUNTIME_PREFLIGHT:
            continue
        if event.get("grant_id") != grant_id:
            continue
        meta = event.get("metadata") or {}
        if not isinstance(meta, Mapping):
            continue
        if meta.get("disposition") != "allow":
            continue
        stored = meta.get("action_hash") or event.get("action_hash")
        if stored == action_hash:
            return True
    return False


def pf_trace_ref_from_obligation(obligation: Mapping[str, Any]) -> dict[str, str]:
    """Build pf_trace_ref from a PF obligation export (id + content hash)."""
    trace_id = obligation.get("pf_trace_id") or obligation.get("grant_id")
    if not isinstance(trace_id, str) or not trace_id.strip():
        raise GrantValidationError("PF obligation missing pf_trace_id / grant_id for ref")
    digest = obligation.get("pf_trace_hash") or obligation.get("obligation_hash")
    if not isinstance(digest, str) or not _SHA256_RE.match(digest):
        digest = compute_hash(dict(obligation))
    return {"pf_trace_id": trace_id, "pf_trace_hash": digest}


def pcs_release_ref_from_manifest(manifest: Mapping[str, Any]) -> dict[str, str]:
    """Build pcs_release_ref from a PCS release manifest."""
    release_id = (
        manifest.get("pcs_release_id")
        or (manifest.get("source") or {}).get("grant_id")
        or manifest.get("manifest_version")
    )
    if not isinstance(release_id, str) or not release_id.strip():
        raise GrantValidationError("PCS manifest missing pcs_release_id for ref")
    digest = manifest.get("pcs_release_hash") or manifest.get("manifest_hash")
    if not isinstance(digest, str) or not _SHA256_RE.match(digest):
        digest = compute_hash(dict(manifest))
    return {"pcs_release_id": str(release_id), "pcs_release_hash": digest}


def validate_claimed_export_refs(
    *,
    export_claimed: bool,
    pf_trace_ref: Mapping[str, Any] | None = None,
    pcs_release_ref: Mapping[str, Any] | None = None,
    require_pf: bool = False,
    require_pcs: bool = False,
) -> None:
    """
    Fail closed when an export is claimed but PF/PCS refs are missing or malformed.

    ``export_claimed`` means the caller asserts PF and/or PCS artifacts exist.
    """
    if not export_claimed:
        return
    if require_pf:
        _require_ref(pf_trace_ref, kind="pf_trace_ref", id_key="pf_trace_id", hash_key="pf_trace_hash")
    if require_pcs:
        _require_ref(
            pcs_release_ref,
            kind="pcs_release_ref",
            id_key="pcs_release_id",
            hash_key="pcs_release_hash",
        )


def _require_ref(
    ref: Mapping[str, Any] | None,
    *,
    kind: str,
    id_key: str,
    hash_key: str,
) -> None:
    if not isinstance(ref, Mapping):
        raise GrantValidationError(
            f"export claimed but {kind} missing (fail closed)"
        )
    rid = ref.get(id_key)
    rhash = ref.get(hash_key)
    if not isinstance(rid, str) or not rid.strip():
        raise GrantValidationError(
            f"export claimed but {kind}.{id_key} missing (fail closed)"
        )
    if not isinstance(rhash, str) or not _SHA256_RE.match(rhash):
        raise GrantValidationError(
            f"export claimed but {kind}.{hash_key} invalid (fail closed)"
        )


def assert_export_refs_consistent(
    *,
    action_chain_id: str | None,
    obligation: Mapping[str, Any] | None = None,
    manifest: Mapping[str, Any] | None = None,
) -> None:
    """Fail closed when export artifacts disagree on action_chain_id."""
    if action_chain_id is not None and not _UUID4_RE.match(str(action_chain_id)):
        raise GrantValidationError(
            "action_chain_id must be UUID4 when present on runtime exports"
        )
    for label, art in (("pf_obligation", obligation), ("pcs_manifest", manifest)):
        if art is None:
            continue
        chain = art.get("action_chain_id") or (art.get("source") or {}).get(
            "action_chain_id"
        )
        if chain is None:
            raise GrantValidationError(
                f"{label} missing action_chain_id (fail closed when export claimed)"
            )
        if action_chain_id is not None and str(chain) != str(action_chain_id):
            raise GrantValidationError(
                f"{label} action_chain_id mismatch vs grant chain (fail closed)"
            )
