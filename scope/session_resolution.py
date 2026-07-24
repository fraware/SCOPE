"""Signed session resolution artifacts (P0-E / SCOPE 2.1 WS6)."""

from __future__ import annotations

from typing import Any

import jsonschema

from scope.errors import GrantValidationError
from scope.hash import attach_hash, compute_hash
from scope.ids import utc_now_iso
from scope.signing import Signer, attach_signature


SESSION_RESOLUTION_SCHEMA_NAME = "session_resolution.v2.schema.json"


def load_session_resolution_schema() -> dict[str, Any]:
    """Load the canonical session-resolution JSON Schema from contracts."""
    from scientific_authorization_contracts.loaders import load_schema

    return load_schema(SESSION_RESOLUTION_SCHEMA_NAME)


def validate_session_resolution(artifact: dict[str, Any]) -> None:
    """Validate a session resolution against the canonical v2 schema."""
    schema = load_session_resolution_schema()

    def _normalize(value: Any) -> Any:
        if isinstance(value, tuple):
            return [_normalize(v) for v in value]
        if isinstance(value, list):
            return [_normalize(v) for v in value]
        if isinstance(value, dict):
            return {k: _normalize(v) for k, v in value.items()}
        return value

    try:
        jsonschema.validate(instance=_normalize(dict(artifact)), schema=schema)
    except jsonschema.ValidationError as exc:
        raise GrantValidationError(
            f"Invalid session resolution artifact: {exc.message}"
        ) from exc


def provisional_status(session: Any) -> str:
    """
    Status derived from raw (unverified) votes only.

    Must not be reported as final quorum for institutional grant issuance.
    """
    return str(session.status())


def cryptographically_verified_status(
    *,
    verified_decision_ids: list[str] | tuple[str, ...],
    excluded_vote_ids: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    quorum_met: bool,
    safety_veto: bool = False,
) -> str:
    """
    Status after every contributing vote has passed cryptographic verification.

    Distinct from provisional_status so UI/API cannot report final quorum from
    unverified votes.
    """
    if safety_veto:
        return "safety_veto"
    if quorum_met and verified_decision_ids:
        return "quorum_met_verified"
    if verified_decision_ids:
        return "partially_verified"
    if excluded_vote_ids:
        return "verification_failed"
    return "pending_verification"


def enforce_same_reviewer_role_policy(
    contributing_votes: list[dict[str, Any]],
    quorum_policy: dict[str, Any],
) -> None:
    """
    Same reviewer cannot fill two required roles unless explicitly allowed.

    Set ``quorum_policy.allow_same_reviewer_multiple_roles`` to true to opt in.
    """
    if quorum_policy.get("allow_same_reviewer_multiple_roles"):
        return
    by_reviewer: dict[str, set[str]] = {}
    for vote in contributing_votes:
        rid = str(vote.get("reviewer_id") or "")
        role = str(vote.get("reviewer_role") or "")
        if not rid or not role:
            continue
        by_reviewer.setdefault(rid, set()).add(role)
    offenders = {
        rid: sorted(roles) for rid, roles in by_reviewer.items() if len(roles) > 1
    }
    if offenders:
        raise GrantValidationError(
            "Same reviewer cannot fill two required roles without explicit policy "
            f"(allow_same_reviewer_multiple_roles); offenders={offenders}"
        )


def build_session_resolution_artifact(
    *,
    session_id: str,
    packet_id: str,
    packet_hash: str,
    verified_decision_ids: list[str],
    verified_reviewer_ids: list[str],
    verified_roles: list[str],
    excluded_vote_ids: list[dict[str, Any]],
    superseded_vote_ids: list[str],
    quorum_policy_hash: str,
    resolved_authorization_envelope: dict[str, Any],
    resolver_identity: dict[str, Any],
    resolver_signer: Signer | None = None,
    provisional_status_value: str | None = None,
    cryptographically_verified_status_value: str | None = None,
    contributing_verified_decisions: list[dict[str, Any]] | None = None,
    require_signature: bool = True,
) -> dict[str, Any]:
    """
    Create a canonical signed multi-party session resolution artifact.

    Only this signed resolution may authorize session grant issuance.
    """
    if require_signature and resolver_signer is None:
        raise GrantValidationError(
            "Signed session resolution requires a resolver_signer"
        )
    if not resolver_identity or not resolver_identity.get("resolver_id"):
        raise GrantValidationError("resolver_identity.resolver_id is required")

    artifact: dict[str, Any] = {
        "session_id": session_id,
        "session_resolution_id": f"{session_id}-resolution",
        "packet_id": packet_id,
        "packet_hash": packet_hash,
        "verified_decision_ids": list(verified_decision_ids),
        "verified_reviewer_ids": list(verified_reviewer_ids),
        "verified_roles": list(verified_roles),
        "excluded_vote_ids": [
            {
                key: value
                for key, value in {
                    "vote_id": str(
                        item.get("vote_id") or item.get("decision_id") or "unknown"
                    ),
                    "decision_id": item.get("decision_id"),
                    "reviewer_id": item.get("reviewer_id"),
                    "reviewer_role": item.get("reviewer_role"),
                    "reason": str(item.get("reason") or "excluded"),
                }.items()
                if value is not None
            }
            for item in excluded_vote_ids
        ],
        "superseded_vote_ids": list(superseded_vote_ids),
        "quorum_policy_hash": quorum_policy_hash,
        "resolved_authorization_envelope": dict(resolved_authorization_envelope),
        "resolver_identity": dict(resolver_identity),
        "resolved_at": utc_now_iso(),
    }
    if provisional_status_value is not None:
        artifact["provisional_status"] = provisional_status_value
    if cryptographically_verified_status_value is not None:
        artifact["cryptographically_verified_status"] = (
            cryptographically_verified_status_value
        )
    if contributing_verified_decisions is not None:
        artifact["contributing_verified_decisions"] = list(
            contributing_verified_decisions
        )

    artifact = attach_hash(artifact, "resolution_hash")

    if resolver_signer is not None:
        key_id = resolver_signer.public_key_ref()
        artifact["resolver_identity"] = {
            **artifact["resolver_identity"],
            "resolver_key_id": key_id,
        }
        # Re-hash after binding resolver key id into identity.
        artifact = attach_hash(artifact, "resolution_hash")
        artifact["signed_payload_hash"] = artifact["resolution_hash"]
        artifact["resolver_signature"] = resolver_signer.sign(
            artifact, "resolution_hash"
        )
        artifact["signature_algorithm"] = "Ed25519"
        # Keep attach_signature metadata path available for key-binding checks
        # without mutating the already-computed resolution_hash.
        _ = attach_signature
    elif not require_signature:
        # Development-only unsigned placeholder — not grant-eligible in production.
        artifact["resolver_signature"] = ""

    if require_signature:
        validate_session_resolution(artifact)
    return artifact


def resolution_hash_for_votes(
    *,
    session_id: str,
    packet_id: str,
    packet_hash: str,
    verified_decision_ids: list[str],
    verified_reviewer_ids: list[str],
    verified_roles: list[str],
    excluded_vote_ids: list[dict[str, Any]],
    superseded_vote_ids: list[str],
    quorum_policy_hash: str,
    resolved_authorization_envelope: dict[str, Any],
    resolver_identity: dict[str, Any],
    resolved_at: str,
) -> str:
    """Compute resolution hash for the canonical unsigned payload fields."""
    payload = {
        "session_id": session_id,
        "packet_id": packet_id,
        "packet_hash": packet_hash,
        "verified_decision_ids": list(verified_decision_ids),
        "verified_reviewer_ids": list(verified_reviewer_ids),
        "verified_roles": list(verified_roles),
        "excluded_vote_ids": list(excluded_vote_ids),
        "superseded_vote_ids": list(superseded_vote_ids),
        "quorum_policy_hash": quorum_policy_hash,
        "resolved_authorization_envelope": dict(resolved_authorization_envelope),
        "resolver_identity": dict(resolver_identity),
        "resolved_at": resolved_at,
    }
    return compute_hash(payload, field_name="resolution_hash")
