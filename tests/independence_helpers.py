"""Shared AS-02 independence reviewer helpers for production-path tests."""

from __future__ import annotations

from typing import Any


def independence_reviewer(
    reviewer_id: str,
    role: str = "protocol_owner",
    *,
    identity_assurance_level: str | None = None,
    relationship_to_evidence_producer: str = "none",
    relationship_to_action_owner: str = "unknown",
    saw_model_recommendations: bool = False,
    blinding_condition: str = "not_applicable",
    conflict_declared: bool = False,
    statement: str = "No conflict declared for test.",
    declared_at: str = "2026-07-24T20:00:00Z",
    actual_scope_of_review: str = "Packet artifacts and requested authorization envelope.",
    required_expertise: list[str] | None = None,
    domain: str | None = None,
) -> dict[str, Any]:
    """Build a reviewer dict with a complete independence v1 block."""
    independence: dict[str, Any] = {
        "independence_schema_version": "scope-reviewer-independence-v1",
        "role": role,
        "conflict_declaration": {
            "declared": conflict_declared,
            "statement": statement,
            "declared_at": declared_at,
        },
        "relationship_to_evidence_producer": relationship_to_evidence_producer,
        "relationship_to_action_owner": relationship_to_action_owner,
        "required_expertise": list(required_expertise or []),
        "actual_scope_of_review": actual_scope_of_review,
        "saw_model_recommendations": saw_model_recommendations,
        "blinding_condition": blinding_condition,
    }
    if domain is not None:
        independence["domain"] = domain
    if identity_assurance_level is not None:
        independence["identity_assurance_level"] = identity_assurance_level
    out: dict[str, Any] = {
        "reviewer_id": reviewer_id,
        "role": role,
        "declared_expertise": list(required_expertise or []),
        "conflict_declared": conflict_declared,
        "independence": independence,
    }
    if domain is not None:
        out["domain"] = domain
    return out
