"""Shared grant lifecycle status derivation for ledger backends (SCOPE 2.2)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from scientific_authorization_contracts.status import (
    derive_lifecycle_status,
    normalize_status,
    status_counters,
)

from scope.hash import compute_hash
from scope.runtime_event_types import is_grant_use_event


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def maximum_uses_from_grant(grant: Mapping[str, Any] | None) -> int | None:
    """Resolve cardinality ceiling from a grant artifact (None = unbounded)."""
    if not grant:
        return None
    # Optional usage_budget.max_uses is an alias (SCOPE-AS-04); not a monetary budget.
    budget = (grant.get("constraints") or {}).get("usage_budget")
    if isinstance(budget, Mapping) and budget.get("max_uses") is not None:
        return int(budget["max_uses"])
    card = (
        (grant.get("authorization") or {})
        .get("authorization_envelope", {})
        .get("cardinality", {})
        or {}
    )
    max_uses = card.get("maximum_uses")
    mode = str(card.get("mode") or "unbounded")
    if max_uses is None and (
        mode == "single" or bool((grant.get("constraints") or {}).get("single_use"))
    ):
        return 1
    if max_uses is None:
        return None
    return int(max_uses)


def action_hash_for_runtime(action: Any) -> str:
    """Canonical hash of a runtime action context for consume idempotency."""
    if hasattr(action, "to_dict"):
        payload = action.to_dict()
    elif isinstance(action, Mapping):
        payload = dict(action)
    else:
        payload = {"value": str(action)}
    return compute_hash(payload)


def _event_action_hash(event: Mapping[str, Any]) -> str | None:
    if event.get("action_hash"):
        return str(event["action_hash"])
    meta = event.get("metadata") or {}
    if isinstance(meta, Mapping) and meta.get("action_hash"):
        return str(meta["action_hash"])
    return None


def last_use_facts(
    events: list[Mapping[str, Any]],
    *,
    sequences: list[int | None] | None = None,
) -> tuple[str | None, int | None]:
    """Return (last_use_event_id, last_use_sequence) from grant use events."""
    last_id: str | None = None
    last_seq: int | None = None
    for idx, event in enumerate(events):
        if not is_grant_use_event(event):
            continue
        last_id = str(event.get("event_id") or "") or None
        if sequences is not None and idx < len(sequences) and sequences[idx] is not None:
            last_seq = int(sequences[idx])  # type: ignore[arg-type]
        elif event.get("seq") is not None:
            last_seq = int(event["seq"])  # type: ignore[arg-type]
        else:
            last_seq = idx + 1
    return last_id, last_seq


def build_grant_status(
    grant_id: str,
    events: list[Mapping[str, Any]],
    *,
    maximum_uses: int | None = None,
    sequences: list[int | None] | None = None,
    checked_at: str | None = None,
) -> dict[str, Any]:
    """
    Build authoritative grant status from ledger facts.

    Writers emit ``exhausted`` (not legacy used/consumed). ``active`` may have
    ``use_count > 0`` while uses remain.
    """
    use_events = [e for e in events if is_grant_use_event(e)]
    use_count = len(use_events)
    revoked = any(
        e.get("event_type") in ("grant_revoked", "reviewer_withdrawal") for e in events
    )
    superseded = any(e.get("event_type") == "grant_superseded" for e in events)
    expired = any(e.get("event_type") == "grant_expired" for e in events)
    last_use_event_id, last_use_sequence = last_use_facts(events, sequences=sequences)

    status = derive_lifecycle_status(
        revoked=revoked,
        expired=expired,
        superseded=superseded,
        use_count=use_count,
        maximum_uses=maximum_uses,
    )
    # Normalize any accidental legacy values from callers.
    status = normalize_status(status)

    counters = status_counters(
        use_count=use_count,
        maximum_uses=maximum_uses,
        last_use_event_id=last_use_event_id,
        last_use_sequence=last_use_sequence,
    )

    reason: str | None = None
    if revoked:
        rev = next(
            e
            for e in events
            if e.get("event_type") in ("grant_revoked", "reviewer_withdrawal")
        )
        reason = (rev.get("metadata") or {}).get("reason", "Grant revoked")
    elif superseded:
        reason = "Grant superseded per ledger"
    elif expired:
        exp = next(e for e in events if e.get("event_type") == "grant_expired")
        reason = (exp.get("metadata") or {}).get("reason", "Grant expired")
    elif status == "exhausted":
        reason = "Grant cardinality exhausted"

    used = use_count > 0
    return {
        "grant_id": grant_id,
        "status": status,
        "checked_at": checked_at or _utc_now(),
        "used": used,
        "revoked": revoked,
        "superseded": superseded,
        "expired": expired,
        "reason": reason,
        "event_count": len(events),
        **counters,
    }


def resolve_consume_idempotency(
    *,
    existing_event: Mapping[str, Any] | None,
    action_hash: str | None,
) -> dict[str, Any] | None:
    """
    Classify an existing consume row for the (grant, key) domain.

    Returns a result dict for replay or conflict, or None if no existing event.
    Caller must still attach ``uses`` / etc.
    """
    if existing_event is None:
        return None
    stored = _event_action_hash(existing_event)
    if (
        action_hash is None
        or stored is None
        or stored == action_hash
    ):
        return {
            "consumed": True,
            "event": dict(existing_event),
            "idempotent_replay": True,
        }
    return {
        "consumed": False,
        "code": "idempotency_conflict",
        "reason": (
            "Idempotency key already used for a different action_hash on this grant"
        ),
        "event": dict(existing_event),
    }
