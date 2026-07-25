"""Globally unique artifact identifiers for SCOPE 2.0."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def new_uuid() -> str:
    """Return a collision-resistant UUID4 hex string (32 chars)."""
    return uuid.uuid4().hex.upper()


def new_action_chain_id() -> str:
    """Return a canonical UUID4 string for the proposed-action lifecycle."""
    return str(uuid.uuid4())


def new_artifact_id(prefix: str) -> str:
    """
    Globally unique artifact ID.

    Format: ``{PREFIX}-{UUID4HEX}`` (no truncated fragments).
    """
    return f"{prefix}-{new_uuid()}"


def new_packet_id() -> str:
    return new_artifact_id("SCOPE-PKT")


def new_decision_id() -> str:
    return new_artifact_id("SCOPE-DEC")


def new_grant_id() -> str:
    return new_artifact_id("SCOPE-GRANT")


def new_event_id() -> str:
    return new_artifact_id("SCOPE-EVT")


def new_session_id() -> str:
    return new_artifact_id("SCOPE-SESS")


def new_vote_id() -> str:
    return new_artifact_id("SCOPE-VOTE")


def new_queue_id() -> str:
    return new_artifact_id("SCOPE-QUEUE")


def new_capability_id() -> str:
    return new_artifact_id("CAP")


def artifact_identity(
    *,
    tenant_id: str | None,
    artifact_type: str,
    artifact_id: str,
    schema_version: str,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Standard identity block for SCOPE artifacts."""
    return {
        "tenant_id": tenant_id or "default",
        "artifact_type": artifact_type,
        "artifact_id": artifact_id,
        "created_at": created_at or utc_now_iso(),
        "schema_version": schema_version,
    }
