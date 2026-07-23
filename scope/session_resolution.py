"""Signed session resolution artifacts (P0-E)."""

from __future__ import annotations

from typing import Any

from scope.hash import attach_hash, compute_hash
from scope.ids import utc_now_iso
from scope.signing import Signer, attach_signature


def build_session_resolution_artifact(
    *,
    session_id: str,
    packet_hash: str,
    verified_decision_ids: list[str],
    verified_reviewer_ids: list[str],
    quorum_policy_hash: str,
    resolved_authorization_envelope: dict[str, Any],
    resolver_signer: Signer | None = None,
) -> dict[str, Any]:
    """Create a signed multi-party session resolution artifact."""
    artifact: dict[str, Any] = {
        "session_id": session_id,
        "packet_hash": packet_hash,
        "verified_decision_ids": list(verified_decision_ids),
        "verified_reviewer_ids": list(verified_reviewer_ids),
        "quorum_policy_hash": quorum_policy_hash,
        "resolved_authorization_envelope": resolved_authorization_envelope,
        "resolved_at": utc_now_iso(),
    }
    artifact["resolution_hash"] = compute_hash(artifact)
    artifact = attach_hash(artifact, "resolution_hash")
    if resolver_signer is not None:
        artifact = attach_signature(
            artifact,
            resolver_signer,
            hash_field="resolution_hash",
            signature_field="resolver_signature",
        )
        artifact["signed_payload_hash"] = artifact["resolution_hash"]
        artifact["resolver_signature"] = resolver_signer.sign(artifact, "resolution_hash")
        artifact["signature_algorithm"] = "Ed25519"
    return artifact
