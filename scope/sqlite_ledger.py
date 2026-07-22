"""SQLite transactional event ledger (single-node reference implementation)."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scope.errors import LedgerError
from scope.hash import attach_hash, verify_hash
from scope.ids import new_event_id
from scope.ledger_sinks import (
    DeliveringSink,
    LedgerDeliveryError,
    is_high_risk_ledger_event,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    event_type TEXT NOT NULL,
    event_json TEXT NOT NULL,
    event_hash TEXT NOT NULL UNIQUE,
    previous_event_hash TEXT NOT NULL,
    idempotency_key TEXT,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_idempotency
    ON ledger_events(tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ledger_tenant_seq ON ledger_events(tenant_id, seq);
CREATE INDEX IF NOT EXISTS idx_ledger_grant ON ledger_events(event_type);

CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    delivered_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS auth_artifacts (
    artifact_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    artifact_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class SqliteScopeLedger:
    """
    Transactional hash-chained ledger using SQLite BEGIN IMMEDIATE.

    Provides atomic sequence allocation, unique event IDs, idempotency,
    tenant partitioning, and optional outbox rows for remote delivery.
    """

    GENESIS_HASH = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

    def __init__(
        self,
        path: str | Path,
        *,
        tenant_id: str = "default",
        delivering_sink: DeliveringSink | None = None,
    ) -> None:
        if not tenant_id or not str(tenant_id).strip():
            raise LedgerError("SqliteScopeLedger requires a non-empty tenant_id")
        self.path = Path(path)
        self.tenant_id = str(tenant_id)
        self._delivering = delivering_sink
        self._lock = threading.RLock()
        self._delivery_failures = 0
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()
        self._verify_chain()

    def _bound_tenant(self, tenant_id: str | None) -> str:
        """Mandatory tenant binding — cross-tenant access cannot omit WHERE."""
        tenant = str(tenant_id or self.tenant_id).strip()
        if not tenant:
            raise LedgerError("tenant_id is required")
        if tenant != self.tenant_id:
            raise LedgerError(
                f"Cross-tenant access denied: ledger bound to '{self.tenant_id}', "
                f"requested '{tenant}'"
            )
        return tenant

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @property
    def delivery_failure_count(self) -> int:
        return self._delivery_failures

    def _last_hash_unlocked(self, tenant_id: str) -> str:
        row = self._conn.execute(
            "SELECT event_hash FROM ledger_events WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1",
            (tenant_id,),
        ).fetchone()
        return str(row["event_hash"]) if row else self.GENESIS_HASH

    @property
    def last_hash(self) -> str:
        with self._lock:
            return self._last_hash_unlocked(self.tenant_id)

    def _verify_chain(self) -> None:
        rows = self._conn.execute(
            "SELECT event_json, event_hash, previous_event_hash, tenant_id FROM ledger_events "
            "ORDER BY tenant_id, seq"
        ).fetchall()
        prev_by_tenant: dict[str, str] = {}
        for row in rows:
            tenant = str(row["tenant_id"])
            prev = prev_by_tenant.get(tenant, self.GENESIS_HASH)
            if row["previous_event_hash"] != prev:
                raise LedgerError(f"Ledger hash chain broken for tenant {tenant}")
            event = json.loads(row["event_json"])
            if not verify_hash(event, "event_hash"):
                raise LedgerError(f"Invalid event hash: {event.get('event_id')}")
            if event["event_hash"] != row["event_hash"]:
                raise LedgerError("Stored event_hash mismatch")
            prev_by_tenant[tenant] = str(row["event_hash"])

    def append(
        self,
        event_type: str,
        *,
        actor_id: str | None = None,
        reviewer_role: str | None = None,
        packet_id: str | None = None,
        decision_id: str | None = None,
        grant_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        tenant_id: str | None = None,
        idempotency_key: str | None = None,
        enqueue_outbox: bool = True,
    ) -> dict[str, Any]:
        tenant = self._bound_tenant(tenant_id)
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                if idempotency_key:
                    existing = self._conn.execute(
                        "SELECT event_json FROM ledger_events "
                        "WHERE tenant_id = ? AND idempotency_key = ?",
                        (tenant, idempotency_key),
                    ).fetchone()
                    if existing:
                        self._conn.execute("COMMIT")
                        payload: dict[str, Any] = json.loads(existing["event_json"])
                        return payload

                event: dict[str, Any] = {
                    "event_id": new_event_id(),
                    "timestamp": _utc_now(),
                    "event_type": event_type,
                    "tenant_id": tenant,
                    "previous_event_hash": self._last_hash_unlocked(tenant),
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
                if metadata:
                    event["metadata"] = metadata

                high_risk = is_high_risk_ledger_event(event_type, metadata)
                if self._delivering:
                    try:
                        state = self._delivering.deliver_remote(event, fail_closed=high_risk)
                    except LedgerDeliveryError as exc:
                        self._conn.execute("ROLLBACK")
                        raise LedgerError(str(exc)) from exc
                    event["delivery_state"] = state
                    if state in ("failed", "spooled"):
                        self._delivery_failures += 1
                else:
                    event["delivery_state"] = "delivered"

                event = attach_hash(event, "event_hash")
                self._conn.execute(
                    "INSERT INTO ledger_events "
                    "(event_id, tenant_id, event_type, event_json, event_hash, "
                    "previous_event_hash, idempotency_key, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        event["event_id"],
                        tenant,
                        event_type,
                        json.dumps(event, sort_keys=True),
                        event["event_hash"],
                        event["previous_event_hash"],
                        idempotency_key,
                        event["timestamp"],
                    ),
                )
                if enqueue_outbox and self._delivering and self._delivering.remote_sinks:
                    self._conn.execute(
                        "INSERT INTO outbox (event_id, tenant_id, payload_json, created_at) "
                        "VALUES (?, ?, ?, ?)",
                        (
                            event["event_id"],
                            tenant,
                            json.dumps(event, sort_keys=True),
                            event["timestamp"],
                        ),
                    )
                self._conn.execute("COMMIT")
                return event
            except sqlite3.IntegrityError as exc:
                self._conn.execute("ROLLBACK")
                raise LedgerError(f"Ledger integrity violation: {exc}") from exc
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def persist_auth_transaction(
        self,
        *,
        decision: dict[str, Any],
        grant: dict[str, Any],
        queue_transition: dict[str, Any] | None = None,
        tenant_id: str | None = None,
        actor_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Atomically persist verified decision, grant, optional queue transition,
        ledger event, and outbox event for high-risk authorization.
        """
        tenant = self._bound_tenant(tenant_id)
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                now = _utc_now()
                for artifact_type, artifact in (
                    ("decision", decision),
                    ("grant", grant),
                ):
                    artifact_id = str(
                        artifact.get("decision_id") or artifact.get("grant_id")
                    )
                    self._conn.execute(
                        "INSERT OR REPLACE INTO auth_artifacts "
                        "(artifact_id, tenant_id, artifact_type, artifact_json, created_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            artifact_id,
                            tenant,
                            artifact_type,
                            json.dumps(artifact, sort_keys=True),
                            now,
                        ),
                    )
                if queue_transition:
                    qid = str(queue_transition.get("queue_id") or new_event_id())
                    self._conn.execute(
                        "INSERT OR REPLACE INTO auth_artifacts "
                        "(artifact_id, tenant_id, artifact_type, artifact_json, created_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            qid,
                            tenant,
                            "queue_transition",
                            json.dumps(queue_transition, sort_keys=True),
                            now,
                        ),
                    )

                event: dict[str, Any] = {
                    "event_id": new_event_id(),
                    "timestamp": now,
                    "event_type": "grant_issued",
                    "tenant_id": tenant,
                    "previous_event_hash": self._last_hash_unlocked(tenant),
                    "delivery_state": "pending",
                    "packet_id": grant.get("source", {}).get("packet_id"),
                    "decision_id": decision.get("decision_id"),
                    "grant_id": grant.get("grant_id"),
                    "metadata": {
                        "atomic_auth_transaction": True,
                        "approved_scope": (decision.get("decision") or {}).get(
                            "approved_scope"
                        ),
                    },
                }
                if actor_id:
                    event["actor_id"] = actor_id

                if self._delivering:
                    try:
                        state = self._delivering.deliver_remote(event, fail_closed=True)
                    except LedgerDeliveryError as exc:
                        self._conn.execute("ROLLBACK")
                        raise LedgerError(str(exc)) from exc
                    event["delivery_state"] = state
                else:
                    event["delivery_state"] = "delivered"

                event = attach_hash(event, "event_hash")
                self._conn.execute(
                    "INSERT INTO ledger_events "
                    "(event_id, tenant_id, event_type, event_json, event_hash, "
                    "previous_event_hash, idempotency_key, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        event["event_id"],
                        tenant,
                        "grant_issued",
                        json.dumps(event, sort_keys=True),
                        event["event_hash"],
                        event["previous_event_hash"],
                        f"auth:{grant.get('grant_id')}",
                        now,
                    ),
                )
                self._conn.execute(
                    "INSERT INTO outbox (event_id, tenant_id, payload_json, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        event["event_id"],
                        tenant,
                        json.dumps(event, sort_keys=True),
                        now,
                    ),
                )
                self._conn.execute("COMMIT")
                return event
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def events(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        tenant = self._bound_tenant(tenant_id)
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_json FROM ledger_events WHERE tenant_id = ? ORDER BY seq",
                (tenant,),
            ).fetchall()
        return [json.loads(r["event_json"]) for r in rows]

    def drain_outbox(self, *, limit: int = 100) -> int:
        """Deliver pending outbox rows via configured remote sinks; mark delivered."""
        if not self._delivering or not self._delivering.remote_sinks:
            return 0
        delivered = 0
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, event_id, payload_json FROM outbox "
                "WHERE tenant_id = ? AND delivered_at IS NULL "
                "ORDER BY id LIMIT ?",
                (self.tenant_id, limit),
            ).fetchall()
            for row in rows:
                event = json.loads(row["payload_json"])
                try:
                    self._delivering.deliver_remote(event, fail_closed=False)
                except LedgerDeliveryError:
                    self._conn.execute(
                        "UPDATE outbox SET attempts = attempts + 1 WHERE id = ?",
                        (row["id"],),
                    )
                    continue
                self._conn.execute(
                    "UPDATE outbox SET delivered_at = ?, attempts = attempts + 1 WHERE id = ?",
                    (_utc_now(), row["id"]),
                )
                delivered += 1
            self._conn.commit()
        return delivered

    def get_auth_artifact(self, artifact_id: str) -> dict[str, Any] | None:
        """Fetch auth artifact bound to this ledger tenant only."""
        with self._lock:
            row = self._conn.execute(
                "SELECT artifact_json FROM auth_artifacts "
                "WHERE artifact_id = ? AND tenant_id = ?",
                (artifact_id, self.tenant_id),
            ).fetchone()
        if not row:
            return None
        payload: dict[str, Any] = json.loads(row["artifact_json"])
        return payload

    def events_for_grant(self, grant_id: str) -> list[dict[str, Any]]:
        return [e for e in self.events() if e.get("grant_id") == grant_id]

    def grant_used(self, grant_id: str) -> bool:
        return any(e.get("event_type") == "grant_used" for e in self.events_for_grant(grant_id))

    def grant_revoked(self, grant_id: str) -> bool:
        return any(
            e.get("event_type") == "grant_revoked" for e in self.events_for_grant(grant_id)
        )

    def grant_status(self, grant_id: str) -> dict[str, Any]:
        events = self.events_for_grant(grant_id)
        used = self.grant_used(grant_id)
        revoked = self.grant_revoked(grant_id)
        expired = any(e.get("event_type") == "grant_expired" for e in events)
        status = "active"
        reason = None
        if revoked:
            status = "revoked"
            reason = "Grant revoked per ledger"
        elif expired:
            status = "expired"
            reason = "Grant expired per ledger"
        elif used:
            status = "used"
        return {
            "grant_id": grant_id,
            "status": status,
            "reason": reason,
            "event_count": len(events),
            "used": used,
            "revoked": revoked,
            "expired": expired,
        }
