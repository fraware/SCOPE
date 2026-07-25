"""Hash-chained JSONL ledger for SCOPE events."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scope.errors import LedgerError
from scope.hash import attach_hash, verify_hash
from scope.ids import new_event_id as _new_event_id
from scope.ledger_sinks import (
    DeliveringSink,
    LedgerDeliveryError,
    build_delivering_sink,
    is_high_risk_ledger_event,
)
from scope.ledger_status import build_grant_status, resolve_consume_idempotency
from scope.runtime_event_types import EVENT_RUNTIME_CONSUME, is_grant_use_event


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class ScopeLedger:
    """Append-only hash-chained JSONL ledger."""

    GENESIS_HASH = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        delivering_sink: DeliveringSink | None = None,
    ) -> None:
        self.path = Path(path) if path else None
        self._events: list[dict[str, Any]] = []
        self._delivery_failures = 0
        self._lock = threading.RLock()
        self._delivering: DeliveringSink | None = None
        if delivering_sink is not None:
            self._delivering = delivering_sink
        elif self.path:
            self._delivering = build_delivering_sink(self.path)
        if self.path and self.path.exists():
            self._load()
        if self._delivering:
            self._delivering.retry_spooled()

    def _load(self) -> None:
        assert self.path is not None
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    self._events.append(json.loads(line))
        self._verify_chain()

    def _verify_chain(self) -> None:
        prev = self.GENESIS_HASH
        for event in self._events:
            if event.get("previous_event_hash") != prev:
                raise LedgerError("Ledger hash chain broken")
            if not verify_hash(event, "event_hash"):
                raise LedgerError(f"Invalid event hash: {event.get('event_id')}")
            prev = event["event_hash"]

    @property
    def last_hash(self) -> str:
        if not self._events:
            return self.GENESIS_HASH
        return str(self._events[-1]["event_hash"])

    @property
    def delivery_failure_count(self) -> int:
        return self._delivery_failures

    def append(
        self,
        event_type: str,
        *,
        actor_id: str | None = None,
        reviewer_role: str | None = None,
        packet_id: str | None = None,
        decision_id: str | None = None,
        grant_id: str | None = None,
        action_chain_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        action_hash: str | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        with self._lock:
            if idempotency_key:
                for event in self._events:
                    if event.get("idempotency_key") != idempotency_key:
                        continue
                    # Consume domain is grant-scoped; other events stay tenant-key keyed.
                    if is_grant_use_event(event_type) or is_grant_use_event(event):
                        if event.get("grant_id") != grant_id:
                            continue
                    return event
            return self._append_unlocked(
                event_type,
                actor_id=actor_id,
                reviewer_role=reviewer_role,
                packet_id=packet_id,
                decision_id=decision_id,
                grant_id=grant_id,
                action_chain_id=action_chain_id,
                metadata=metadata,
                idempotency_key=idempotency_key,
                action_hash=action_hash,
            )

    def _append_unlocked(
        self,
        event_type: str,
        *,
        actor_id: str | None = None,
        reviewer_role: str | None = None,
        packet_id: str | None = None,
        decision_id: str | None = None,
        grant_id: str | None = None,
        action_chain_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        action_hash: str | None = None,
    ) -> dict[str, Any]:
        event: dict[str, Any] = {
            "event_id": _new_event_id(),
            "timestamp": _utc_now(),
            "event_type": event_type,
            "previous_event_hash": self.last_hash,
            "delivery_state": "pending",
        }
        if actor_id:
            event["actor_id"] = actor_id
        if reviewer_role:
            event["reviewer_role"] = reviewer_role
        if packet_id:
            event["packet_id"] = packet_id
        if decision_id:
            event["decision_id"] = decision_id
        if grant_id:
            event["grant_id"] = grant_id
        if action_chain_id:
            event["action_chain_id"] = action_chain_id
        meta = dict(metadata or {})
        if action_hash:
            event["action_hash"] = action_hash
            meta.setdefault("action_hash", action_hash)
        if meta:
            event["metadata"] = meta
        if idempotency_key:
            event["idempotency_key"] = idempotency_key
        high_risk = is_high_risk_ledger_event(event_type, metadata)
        if self._delivering:
            try:
                state = self._delivering.deliver_remote(event, fail_closed=high_risk)
            except LedgerDeliveryError as exc:
                raise LedgerError(str(exc)) from exc
            event["delivery_state"] = state
            if state in ("failed", "spooled"):
                self._delivery_failures += 1
        else:
            event["delivery_state"] = "delivered"

        event = attach_hash(event, "event_hash")
        self._events.append(event)
        if self.path:
            from scope.ledger_sinks import LocalJsonlSink

            LocalJsonlSink(self.path).append(event)
        return event

    def events(self) -> list[dict[str, Any]]:
        return list(self._events)

    def events_for_grant(self, grant_id: str) -> list[dict[str, Any]]:
        return [e for e in self._events if e.get("grant_id") == grant_id]

    def grant_use_count(self, grant_id: str) -> int:
        return sum(1 for e in self.events_for_grant(grant_id) if is_grant_use_event(e))

    def try_consume_grant_use(
        self,
        grant_id: str,
        *,
        max_uses: int | None,
        metadata: dict[str, Any] | None = None,
        actor_id: str | None = None,
        idempotency_key: str | None = None,
        action_hash: str | None = None,
        action_chain_id: str | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        """Atomically consume one use under an in-process lock (JSONL reference)."""
        with self._lock:
            if idempotency_key:
                existing = None
                for event in self._events:
                    if (
                        is_grant_use_event(event)
                        and event.get("grant_id") == grant_id
                        and event.get("idempotency_key") == idempotency_key
                    ):
                        existing = event
                        break
                classified = resolve_consume_idempotency(
                    existing_event=existing,
                    action_hash=action_hash,
                )
                if classified is not None:
                    classified["uses"] = self.grant_use_count(grant_id)
                    return classified
            if self.grant_revoked(grant_id):
                return {
                    "consumed": False,
                    "uses": self.grant_use_count(grant_id),
                    "code": "grant_revoked",
                    "reason": "Grant revoked per ledger",
                }
            if self.grant_superseded(grant_id):
                return {
                    "consumed": False,
                    "uses": self.grant_use_count(grant_id),
                    "code": "grant_superseded",
                    "reason": "Grant superseded per ledger",
                }
            uses = self.grant_use_count(grant_id)
            if max_uses is not None and uses >= int(max_uses):
                return {
                    "consumed": False,
                    "uses": uses,
                    "code": "cardinality_exhausted",
                    "reason": "Grant cardinality exhausted",
                }
            event = self._append_unlocked(
                EVENT_RUNTIME_CONSUME,
                grant_id=grant_id,
                metadata=metadata,
                actor_id=actor_id,
                idempotency_key=idempotency_key,
                action_hash=action_hash,
                action_chain_id=action_chain_id,
            )
            return {
                "consumed": True,
                "uses": uses + 1,
                "event": event,
                "idempotent_replay": False,
            }

    def grant_used(self, grant_id: str) -> bool:
        """Return True if ledger records a prior grant use for this grant."""
        return any(is_grant_use_event(e) for e in self.events_for_grant(grant_id))

    def grant_revoked(self, grant_id: str) -> bool:
        return any(
            e.get("event_type") in ("grant_revoked", "reviewer_withdrawal")
            for e in self.events_for_grant(grant_id)
        )

    def grant_superseded(self, grant_id: str) -> bool:
        return any(
            e.get("event_type") == "grant_superseded" for e in self.events_for_grant(grant_id)
        )

    def grant_status(
        self,
        grant_id: str,
        *,
        maximum_uses: int | None = None,
    ) -> dict[str, Any]:
        events = self.events_for_grant(grant_id)
        return build_grant_status(grant_id, events, maximum_uses=maximum_uses)

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            for event in self._events:
                fh.write(json.dumps(event, sort_keys=True) + "\n")
