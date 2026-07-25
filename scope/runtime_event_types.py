"""Shared runtime ledger event type constants (no heavy imports)."""

from __future__ import annotations

from typing import Any, Mapping

EVENT_RUNTIME_PREFLIGHT = "runtime_preflight"
EVENT_RUNTIME_CONSUME = "runtime_consume"
EVENT_RUNTIME_BLOCKED = "runtime_blocked"
EVENT_REVOCATION_STATUS_OBSERVED = "revocation_status_observed"

GRANT_USE_EVENT_TYPES = frozenset({"grant_used", EVENT_RUNTIME_CONSUME})

RUNTIME_BLOCKED_EVENT_TYPES = frozenset(
    {
        EVENT_RUNTIME_BLOCKED,
        "runtime_violation",
        "runtime_scope_violation",
        "runtime_scope_violation_attempted",
    }
)


def is_grant_use_event(event: Mapping[str, Any] | str | None) -> bool:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or "") in GRANT_USE_EVENT_TYPES
    return str(event or "") in GRANT_USE_EVENT_TYPES


def is_runtime_blocked_event(event: Mapping[str, Any] | str | None) -> bool:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or "") in RUNTIME_BLOCKED_EVENT_TYPES
    return str(event or "") in RUNTIME_BLOCKED_EVENT_TYPES


__all__ = [
    "EVENT_REVOCATION_STATUS_OBSERVED",
    "EVENT_RUNTIME_BLOCKED",
    "EVENT_RUNTIME_CONSUME",
    "EVENT_RUNTIME_PREFLIGHT",
    "GRANT_USE_EVENT_TYPES",
    "RUNTIME_BLOCKED_EVENT_TYPES",
    "is_grant_use_event",
    "is_runtime_blocked_event",
]
