"""Minimal review queue with explicit workflow state machine."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from scope._version import __version__
from scope.errors import ScopeValidationError
from scope.file_lock import FileLock, lock_path_for
from scope.ids import new_queue_id as _new_queue_id
from scope.review_workflow import (
    OPEN_STATUSES,
    TERMINAL_STATUSES,
    requires_reopen_for_grant,
    validate_transition,
)
from scope.schema_util import validate_artifact

DEFAULT_QUEUE_DIR = Path(".scope/queues")
DEFAULT_SLA_HOURS = 72


def resolve_queue_dir(
    queue_dir: str | Path | None = None,
    *,
    tenant_id: str | None = None,
) -> Path:
    """Resolve queue directory with optional tenant namespace."""
    base = Path(queue_dir) if queue_dir else DEFAULT_QUEUE_DIR
    if tenant_id:
        safe = "".join(c for c in tenant_id if c.isalnum() or c in ("-", "_"))
        if not safe:
            raise ScopeValidationError("Invalid tenant_id for queue namespace")
        return base / safe
    return base


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class ReviewQueue:
    """Single review queue entry backed by a JSON artifact."""

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    @classmethod
    def create(
        cls,
        packet: dict[str, Any],
        *,
        sla_hours: int = DEFAULT_SLA_HOURS,
        queue_dir: str | Path | None = None,
        persist: bool = True,
    ) -> ReviewQueue:
        created = _utc_now()
        due = (_parse_ts(created) + timedelta(hours=sla_hours)).replace(microsecond=0)
        due_at = due.isoformat().replace("+00:00", "Z")
        artifact: dict[str, Any] = {
            "queue_id": _new_queue_id(),
            "queue_version": __version__,
            "packet_id": packet["packet_id"],
            "status": "open",
            "created_at": created,
            "due_at": due_at,
            "sla_hours": sla_hours,
            "packet_snapshot": {
                "packet_id": packet["packet_id"],
                "scientific_action_type": packet["review_request"]["scientific_action_type"],
                "requested_tool": packet["review_request"]["requested_tool"],
                "akta_admissibility": packet["review_request"].get("akta_admissibility"),
            },
        }
        review_mode = packet.get("review_mode")
        if review_mode:
            artifact["review_mode"] = review_mode
            artifact["packet_snapshot"]["review_mode"] = review_mode
        queue = cls(artifact)
        queue.validate()
        if persist:
            target_dir = resolve_queue_dir(queue_dir)
            queue.save(target_dir / f"{artifact['queue_id']}.json")
        return queue

    @classmethod
    def load(cls, path: str | Path) -> ReviewQueue:
        target = Path(path)
        lock = FileLock(lock_path_for(target))
        with lock.hold():
            with target.open(encoding="utf-8") as fh:
                data = json.load(fh)
        queue = cls(data)
        queue.validate()
        return queue

    @property
    def queue_id(self) -> str:
        return str(self._data["queue_id"])

    @property
    def status(self) -> str:
        return str(self._data["status"])

    def to_artifact(self) -> dict[str, Any]:
        return dict(self._data)

    def validate(self) -> None:
        validate_artifact(self._data, "scope_review_queue.schema.json")

    def save(self, path: str | Path | None = None) -> Path:
        if path is None:
            target = DEFAULT_QUEUE_DIR / f"{self.queue_id}.json"
        else:
            target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        lock = FileLock(lock_path_for(target))
        with lock.hold():
            with target.open("w", encoding="utf-8") as fh:
                json.dump(self._data, fh, indent=2, sort_keys=True)
                fh.write("\n")
        return target

    def _transition(self, new_status: str) -> None:
        validate_transition(self.status, new_status)
        self._data["status"] = new_status

    def assign(self, reviewer: dict[str, Any]) -> None:
        if self.status not in ("open", "escalated"):
            raise ScopeValidationError(
                f"Cannot assign reviewer to queue entry in status {self.status}"
            )
        reviewer_id = reviewer.get("reviewer_id")
        role = reviewer.get("role")
        if not reviewer_id or not role:
            raise ScopeValidationError("Reviewer must include reviewer_id and role")
        self._transition("assigned")
        self._data["assigned_at"] = _utc_now()
        self._data["reviewer"] = {
            "reviewer_id": str(reviewer_id),
            "role": str(role),
        }
        self.validate()

    def mark_in_review(self) -> None:
        allowed = {"assigned", "escalated", "needs_information"}
        if self.status not in allowed:
            raise ScopeValidationError(
                f"Cannot mark in_review from status {self.status}; expected {sorted(allowed)}"
            )
        self._transition("in_review")
        self._data["in_review_at"] = _utc_now()
        self.validate()

    def mark_information_received(self) -> None:
        """Transition needs_information -> in_review after requested information arrives."""
        if self.status != "needs_information":
            raise ScopeValidationError(
                f"Cannot mark information_received from status {self.status}; "
                "expected needs_information"
            )
        self._transition("in_review")
        self._data["information_received_at"] = _utc_now()
        self.validate()

    def mark_needs_information(self, *, reason: str = "") -> None:
        self._transition("needs_information")
        self._data["needs_information_at"] = _utc_now()
        if reason:
            self._data["needs_information_reason"] = reason
        self.validate()

    def mark_escalated(
        self,
        escalation_reviewer: dict[str, Any] | None = None,
        *,
        reason: str = "",
        actor_id: str | None = None,
    ) -> None:
        self._transition("escalated")
        self._data["escalated_at"] = _utc_now()
        self._data["escalated"] = True
        if reason:
            self._data["escalation_reason"] = reason
        if actor_id:
            self._data["escalation_actor_id"] = str(actor_id)
        if escalation_reviewer:
            self._data["escalation_reviewer"] = dict(escalation_reviewer)
        self.validate()

    def reopen(self) -> None:
        self._transition("open")
        self._data["reopened_at"] = _utc_now()
        for key in (
            "decided_at",
            "granted_at",
            "closed_at",
            "decision_id",
            "grant_id",
            "close_reason",
        ):
            self._data.pop(key, None)
        self.validate()

    def expire(self) -> None:
        if self.status in TERMINAL_STATUSES:
            raise ScopeValidationError(f"Cannot expire queue entry in status {self.status}")
        self._transition("expired")
        self._data["expired_at"] = _utc_now()
        self.validate()

    def mark_decided(self, decision_id: str) -> None:
        allowed_from = {"assigned", "in_review", "escalated"}
        if self.status == "needs_information":
            raise ScopeValidationError(
                "Cannot mark decided from needs_information; return to in_review first"
            )
        if self.status not in allowed_from:
            raise ScopeValidationError(
                f"Cannot mark decided from queue status {self.status}; "
                f"expected one of {sorted(allowed_from)}"
            )
        self._transition("decided")
        self._data["decided_at"] = _utc_now()
        self._data["decision_id"] = str(decision_id)
        self.validate()

    def mark_granted(self, grant_id: str) -> None:
        if requires_reopen_for_grant(self.status):
            raise ScopeValidationError(
                "Cannot grant from expired status; reopen queue entry first (expired -> open)"
            )
        if self.status != "decided":
            raise ScopeValidationError(
                f"Cannot mark granted from queue status {self.status}; expected decided"
            )
        self._transition("granted")
        self._data["granted_at"] = _utc_now()
        self._data["grant_id"] = str(grant_id)
        self.validate()

    def close(self, *, reason: str = "") -> None:
        if self.status in TERMINAL_STATUSES:
            raise ScopeValidationError(f"Cannot close queue entry in status {self.status}")
        self._transition("closed")
        self._data["closed_at"] = _utc_now()
        if reason:
            self._data["close_reason"] = reason
        self.validate()

    def cancel(self, *, reason: str = "") -> None:
        if self.status in TERMINAL_STATUSES:
            raise ScopeValidationError(f"Cannot cancel queue entry in status {self.status}")
        self._transition("cancelled")
        self._data["cancelled_at"] = _utc_now()
        if reason:
            self._data["cancel_reason"] = reason
        self.validate()

    def complete(self) -> None:
        """Backward-compatible alias: close without grant."""
        self.close(reason="completed_without_grant")

    def is_overdue(self, *, now: datetime | None = None) -> bool:
        if self.status not in OPEN_STATUSES:
            return False
        current = now or datetime.now(timezone.utc)
        return current > _parse_ts(str(self._data["due_at"]))

    def status_summary(self) -> dict[str, Any]:
        return {
            "queue_id": self.queue_id,
            "packet_id": self._data["packet_id"],
            "status": self.status,
            "created_at": self._data["created_at"],
            "due_at": self._data["due_at"],
            "assigned_at": self._data.get("assigned_at"),
            "in_review_at": self._data.get("in_review_at"),
            "needs_information_at": self._data.get("needs_information_at"),
            "escalated_at": self._data.get("escalated_at"),
            "decided_at": self._data.get("decided_at"),
            "granted_at": self._data.get("granted_at"),
            "expired_at": self._data.get("expired_at"),
            "closed_at": self._data.get("closed_at"),
            "overdue": self.is_overdue(),
            "reviewer": self._data.get("reviewer"),
            "escalation_reviewer": self._data.get("escalation_reviewer"),
            "escalation_reason": self._data.get("escalation_reason"),
            "escalation_actor_id": self._data.get("escalation_actor_id"),
            "information_received_at": self._data.get("information_received_at"),
            "decision_id": self._data.get("decision_id"),
            "grant_id": self._data.get("grant_id"),
            "escalated": self._data.get("escalated", False),
        }


def list_queue_files(
    queue_dir: str | Path | None = None,
    *,
    tenant_id: str | None = None,
) -> list[Path]:
    root = resolve_queue_dir(queue_dir, tenant_id=tenant_id)
    if not root.is_dir():
        return []
    return sorted(root.glob("SCOPE-QUEUE-*.json"))


def load_all_queues(queue_dir: str | Path | None = None) -> list[ReviewQueue]:
    return [ReviewQueue.load(path) for path in list_queue_files(queue_dir)]


def queue_metrics(queue_dir: str | Path | None = None) -> dict[str, int]:
    """Count open and overdue queue entries on disk."""
    open_count = 0
    overdue_count = 0
    for queue in load_all_queues(queue_dir):
        if queue.status in OPEN_STATUSES:
            open_count += 1
            if queue.is_overdue():
                overdue_count += 1
    return {"open_queue_count": open_count, "overdue_queue_count": overdue_count}


def aggregate_queue_status(queue_dir: str | Path | None = None) -> dict[str, Any]:
    queues = load_all_queues(queue_dir)
    metrics = queue_metrics(queue_dir)
    status_counts: dict[str, int] = {}
    for queue in queues:
        status_counts[queue.status] = status_counts.get(queue.status, 0) + 1
    return {
        "queue_dir": str(Path(queue_dir) if queue_dir else DEFAULT_QUEUE_DIR),
        "entries": [queue.status_summary() for queue in queues],
        "status_counts": status_counts,
        **metrics,
    }
