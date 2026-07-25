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
from scope.ledger_status import (
    build_grant_status,
    maximum_uses_from_grant,
    resolve_consume_idempotency,
)
from scope.runtime_event_types import EVENT_RUNTIME_CONSUME, is_grant_use_event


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
    grant_id TEXT,
    action_hash TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_tenant_seq ON ledger_events(tenant_id, seq);
CREATE INDEX IF NOT EXISTS idx_ledger_grant ON ledger_events(event_type);

CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    delivered_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    dead_lettered_at TEXT,
    last_error TEXT,
    next_attempt_at TEXT,
    ack_json TEXT
);

CREATE TABLE IF NOT EXISTS auth_artifacts (
    artifact_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    artifact_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL,
    description TEXT NOT NULL
);
"""

# Consume idempotency unique index is applied after column migrations so legacy
# databases (pre-grant_id) do not fail CREATE INDEX during executescript(SCHEMA).
_CONSUME_IDEMPOTENCY_INDEX_SQL = """
CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_consume_idempotency
    ON ledger_events(tenant_id, grant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL
      AND event_type IN ('grant_used', 'runtime_consume')
      AND grant_id IS NOT NULL;
"""

# Incremental migrations for databases created before SCHEMA_VERSION.
# v3: grant_id + action_hash columns; replace tenant-only idempotency unique index
# with grant-scoped consume domain (see docs/migration_2.2.md).
_MIGRATIONS: list[tuple[int, str, str]] = [
    (
        2,
        "outbox_retry_dead_letter_ack",
        """
        ALTER TABLE outbox ADD COLUMN dead_lettered_at TEXT;
        ALTER TABLE outbox ADD COLUMN last_error TEXT;
        ALTER TABLE outbox ADD COLUMN next_attempt_at TEXT;
        ALTER TABLE outbox ADD COLUMN ack_json TEXT;
        """,
    ),
    (
        3,
        "consume_idempotency_domain_action_hash",
        """
        ALTER TABLE ledger_events ADD COLUMN grant_id TEXT;
        ALTER TABLE ledger_events ADD COLUMN action_hash TEXT;
        DROP INDEX IF EXISTS idx_ledger_idempotency;
        """,
    ),
    (
        4,
        "runtime_consume_idempotency_event_types",
        """
        DROP INDEX IF EXISTS idx_ledger_consume_idempotency;
        """,
    ),
]

SCHEMA_VERSION = 4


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
        self._apply_migrations()
        self._verify_chain()

    def _applied_schema_version(self) -> int:
        row = self._conn.execute(
            "SELECT MAX(version) AS v FROM schema_migrations"
        ).fetchone()
        if row is None or row["v"] is None:
            return 1
        return int(row["v"])

    def _apply_migrations(self) -> None:
        """Apply pending schema migrations; record versions for crash-safe upgrades."""
        with self._lock:
            current = self._applied_schema_version()
            # Fresh databases created with current SCHEMA already have new columns;
            # seed baseline version so migrations are not re-applied incorrectly.
            outbox_cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(outbox)").fetchall()
            }
            ledger_cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(ledger_events)").fetchall()
            }
            if current < 1:
                current = 1
            # Full current SCHEMA (includes 2.2 action_hash / grant_id) — bootstrap only.
            fresh_current = (
                "dead_lettered_at" in outbox_cols
                and "action_hash" in ledger_cols
                and "grant_id" in ledger_cols
            )
            if fresh_current and current < SCHEMA_VERSION:
                self._conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations "
                    "(version, applied_at, description) VALUES (?, ?, ?)",
                    (SCHEMA_VERSION, _utc_now(), "bootstrap_current_schema"),
                )
                self._conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_outbox_pending "
                    "ON outbox(tenant_id, delivered_at, dead_lettered_at, next_attempt_at)"
                )
                self._conn.executescript(_CONSUME_IDEMPOTENCY_INDEX_SQL)
                self._conn.commit()
                return
            for version, description, sql in _MIGRATIONS:
                if version <= current:
                    continue
                try:
                    self._conn.executescript(sql)
                except sqlite3.OperationalError as exc:
                    # Column may already exist on partially migrated DBs.
                    if "duplicate column" not in str(exc).lower():
                        raise
                # Backfill grant_id / action_hash from event_json when upgrading to v3.
                if version == 3:
                    self._backfill_consume_idempotency_columns()
                    self._conn.executescript(_CONSUME_IDEMPOTENCY_INDEX_SQL)
                self._conn.execute(
                    "INSERT OR REPLACE INTO schema_migrations "
                    "(version, applied_at, description) VALUES (?, ?, ?)",
                    (version, _utc_now(), description),
                )
                self._conn.commit()
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_outbox_pending "
                "ON outbox(tenant_id, delivered_at, dead_lettered_at, next_attempt_at)"
            )
            # Ensure consume index exists even if already at SCHEMA_VERSION.
            ledger_cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(ledger_events)").fetchall()
            }
            if "grant_id" in ledger_cols and "action_hash" in ledger_cols:
                self._conn.executescript(_CONSUME_IDEMPOTENCY_INDEX_SQL)
            self._conn.commit()

    def _backfill_consume_idempotency_columns(self) -> None:
        """Populate grant_id / action_hash columns from existing event_json rows."""
        rows = self._conn.execute(
            "SELECT seq, event_json FROM ledger_events "
            "WHERE grant_id IS NULL OR action_hash IS NULL"
        ).fetchall()
        for row in rows:
            event = json.loads(row["event_json"])
            grant_id = event.get("grant_id")
            action_hash = event.get("action_hash") or (event.get("metadata") or {}).get(
                "action_hash"
            )
            if grant_id is None and action_hash is None:
                continue
            self._conn.execute(
                "UPDATE ledger_events SET grant_id = COALESCE(grant_id, ?), "
                "action_hash = COALESCE(action_hash, ?) WHERE seq = ?",
                (grant_id, action_hash, row["seq"]),
            )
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
        action_chain_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        tenant_id: str | None = None,
        idempotency_key: str | None = None,
        action_hash: str | None = None,
        enqueue_outbox: bool = True,
    ) -> dict[str, Any]:
        tenant = self._bound_tenant(tenant_id)
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                if idempotency_key:
                    if is_grant_use_event(event_type) and grant_id:
                        existing = self._conn.execute(
                            "SELECT event_json, action_hash FROM ledger_events "
                            "WHERE tenant_id = ? AND grant_id = ? AND idempotency_key = ? "
                            "AND event_type IN ('grant_used', 'runtime_consume')",
                            (tenant, grant_id, idempotency_key),
                        ).fetchone()
                    else:
                        existing = self._conn.execute(
                            "SELECT event_json, action_hash FROM ledger_events "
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
                if action_chain_id:
                    event["action_chain_id"] = action_chain_id
                meta = dict(metadata or {})
                if action_hash:
                    event["action_hash"] = action_hash
                    meta.setdefault("action_hash", action_hash)
                if meta:
                    event["metadata"] = meta

                # Local-commit-first: persist event (+ outbox) then async deliver.
                use_outbox = bool(
                    enqueue_outbox
                    and self._delivering
                    and self._delivering.remote_sinks
                )
                if use_outbox:
                    event["delivery_state"] = "pending"
                elif self._delivering:
                    high_risk = is_high_risk_ledger_event(event_type, metadata)
                    try:
                        state = self._delivering.deliver_remote(
                            event, fail_closed=high_risk
                        )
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
                    "previous_event_hash, idempotency_key, grant_id, action_hash, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        event["event_id"],
                        tenant,
                        event_type,
                        json.dumps(event, sort_keys=True),
                        event["event_hash"],
                        event["previous_event_hash"],
                        idempotency_key,
                        grant_id,
                        action_hash or event.get("action_hash"),
                        event["timestamp"],
                    ),
                )
                if use_outbox:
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

                # Local commit first; remote delivery happens via outbox after COMMIT.
                event["delivery_state"] = "pending"
                event = attach_hash(event, "event_hash")
                self._conn.execute(
                    "INSERT INTO ledger_events "
                    "(event_id, tenant_id, event_type, event_json, event_hash, "
                    "previous_event_hash, idempotency_key, grant_id, action_hash, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        event["event_id"],
                        tenant,
                        "grant_issued",
                        json.dumps(event, sort_keys=True),
                        event["event_hash"],
                        event["previous_event_hash"],
                        f"auth:{grant.get('grant_id')}",
                        grant.get("grant_id"),
                        None,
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
        result = self.process_outbox(limit=limit)
        return int(result.get("delivered", 0))

    def process_outbox(
        self,
        *,
        limit: int = 100,
        max_attempts: int = 8,
        base_backoff_seconds: float = 1.0,
    ) -> dict[str, int]:
        """
        Outbox worker with exponential backoff, ack persistence, and dead-lettering.

        Reference-grade remote delivery — not a live WORM certification.
        """
        from datetime import datetime, timedelta, timezone

        if not self._delivering or not self._delivering.remote_sinks:
            return {"delivered": 0, "retried": 0, "dead_lettered": 0}

        delivered = 0
        retried = 0
        dead_lettered = 0
        now = datetime.now(timezone.utc)
        now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")

        with self._lock:
            rows = self._conn.execute(
                "SELECT id, event_id, payload_json, attempts FROM outbox "
                "WHERE tenant_id = ? AND delivered_at IS NULL "
                "AND dead_lettered_at IS NULL "
                "AND (next_attempt_at IS NULL OR next_attempt_at <= ?) "
                "ORDER BY id LIMIT ?",
                (self.tenant_id, now_iso, limit),
            ).fetchall()
            for row in rows:
                event = json.loads(row["payload_json"])
                attempts = int(row["attempts"] or 0)
                try:
                    state = self._delivering.deliver_remote(event, fail_closed=False)
                    if state in ("failed", "spooled"):
                        raise LedgerDeliveryError(
                            f"Outbox delivery state={state} for {event.get('event_id')}"
                        )
                    ack = {
                        "acked_at": now_iso,
                        "delivery_state": state,
                        "attempt": attempts + 1,
                    }
                    self._conn.execute(
                        "UPDATE outbox SET delivered_at = ?, attempts = ?, "
                        "ack_json = ?, last_error = NULL, next_attempt_at = NULL "
                        "WHERE id = ?",
                        (now_iso, attempts + 1, json.dumps(ack, sort_keys=True), row["id"]),
                    )
                    delivered += 1
                except Exception as exc:  # noqa: BLE001 — record any delivery failure
                    attempts += 1
                    err = str(exc)[:500]
                    if attempts >= max_attempts:
                        self._conn.execute(
                            "UPDATE outbox SET attempts = ?, dead_lettered_at = ?, "
                            "last_error = ? WHERE id = ?",
                            (attempts, now_iso, err, row["id"]),
                        )
                        dead_lettered += 1
                    else:
                        delay = base_backoff_seconds * (2 ** (attempts - 1))
                        nxt = (now + timedelta(seconds=delay)).replace(microsecond=0)
                        next_iso = nxt.isoformat().replace("+00:00", "Z")
                        self._conn.execute(
                            "UPDATE outbox SET attempts = ?, last_error = ?, "
                            "next_attempt_at = ? WHERE id = ?",
                            (attempts, err, next_iso, row["id"]),
                        )
                        retried += 1
            self._conn.commit()
        return {
            "delivered": delivered,
            "retried": retried,
            "dead_lettered": dead_lettered,
        }

    def outbox_dead_letters(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_id, payload_json, attempts, last_error, dead_lettered_at "
                "FROM outbox WHERE tenant_id = ? AND dead_lettered_at IS NOT NULL "
                "ORDER BY id",
                (self.tenant_id,),
            ).fetchall()
        return [
            {
                "event_id": r["event_id"],
                "attempts": r["attempts"],
                "last_error": r["last_error"],
                "dead_lettered_at": r["dead_lettered_at"],
                "payload": json.loads(r["payload_json"]),
            }
            for r in rows
        ]

    def requeue_outbox_dead_letters(
        self,
        *,
        event_ids: list[str] | None = None,
    ) -> int:
        """Operator recovery: clear dead-letter state so the worker can retry."""
        with self._lock:
            if event_ids:
                placeholders = ",".join("?" for _ in event_ids)
                cur = self._conn.execute(
                    f"UPDATE outbox SET dead_lettered_at = NULL, attempts = 0, "
                    f"last_error = NULL, next_attempt_at = NULL "
                    f"WHERE tenant_id = ? AND dead_lettered_at IS NOT NULL "
                    f"AND event_id IN ({placeholders})",
                    (self.tenant_id, *event_ids),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE outbox SET dead_lettered_at = NULL, attempts = 0, "
                    "last_error = NULL, next_attempt_at = NULL "
                    "WHERE tenant_id = ? AND dead_lettered_at IS NOT NULL",
                    (self.tenant_id,),
                )
            self._conn.commit()
            return int(cur.rowcount or 0)

    def load_auth_artifact(
        self, artifact_id: str, *, artifact_type: str | None = None
    ) -> dict[str, Any] | None:
        """Load an auth artifact (grant/decision) from authoritative storage."""
        with self._lock:
            if artifact_type:
                row = self._conn.execute(
                    "SELECT artifact_json FROM auth_artifacts "
                    "WHERE artifact_id = ? AND tenant_id = ? AND artifact_type = ?",
                    (artifact_id, self.tenant_id, artifact_type),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT artifact_json FROM auth_artifacts "
                    "WHERE artifact_id = ? AND tenant_id = ?",
                    (artifact_id, self.tenant_id),
                ).fetchone()
        if not row:
            return None
        payload: dict[str, Any] = json.loads(row["artifact_json"])
        return payload

    def get_auth_artifact(self, artifact_id: str) -> dict[str, Any] | None:
        """Fetch auth artifact bound to this ledger tenant only."""
        return self.load_auth_artifact(artifact_id)

    def events_for_grant(self, grant_id: str) -> list[dict[str, Any]]:
        return [e for e in self.events() if e.get("grant_id") == grant_id]

    def grant_use_count(self, grant_id: str, *, tenant_id: str | None = None) -> int:
        tenant = self._bound_tenant(tenant_id)
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_json FROM ledger_events "
                "WHERE tenant_id = ? AND event_type IN ('grant_used', 'runtime_consume')",
                (tenant,),
            ).fetchall()
        return sum(
            1
            for row in rows
            if json.loads(row["event_json"]).get("grant_id") == grant_id
        )

    def try_consume_grant_use(
        self,
        grant_id: str,
        *,
        max_uses: int | None,
        metadata: dict[str, Any] | None = None,
        tenant_id: str | None = None,
        actor_id: str | None = None,
        idempotency_key: str | None = None,
        action_hash: str | None = None,
        action_chain_id: str | None = None,
        enqueue_outbox: bool = True,
    ) -> dict[str, Any]:
        """
        Atomically consume one grant use under BEGIN IMMEDIATE.

        Idempotency domain is ``(tenant_id, grant_id, idempotency_key)`` with
        ``action_hash`` conflict detection (SCOPE 2.2). Same key+action replays;
        same key+different action returns ``idempotency_conflict``.
        """
        tenant = self._bound_tenant(tenant_id)
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                if idempotency_key:
                    existing = self._conn.execute(
                        "SELECT event_json, action_hash FROM ledger_events "
                        "WHERE tenant_id = ? AND grant_id = ? AND idempotency_key = ? "
                        "AND event_type IN ('grant_used', 'runtime_consume')",
                        (tenant, grant_id, idempotency_key),
                    ).fetchone()
                    if existing is None:
                        # Legacy rows may lack grant_id column backfill.
                        existing = self._conn.execute(
                            "SELECT event_json, action_hash FROM ledger_events "
                            "WHERE tenant_id = ? AND idempotency_key = ? "
                            "AND event_type IN ('grant_used', 'runtime_consume')",
                            (tenant, idempotency_key),
                        ).fetchone()
                        if existing is not None:
                            legacy = json.loads(existing["event_json"])
                            if legacy.get("grant_id") != grant_id:
                                existing = None
                    if existing is not None:
                        event = json.loads(existing["event_json"])
                        if existing["action_hash"] and not event.get("action_hash"):
                            event["action_hash"] = existing["action_hash"]
                        classified = resolve_consume_idempotency(
                            existing_event=event,
                            action_hash=action_hash,
                        )
                        assert classified is not None
                        self._conn.execute("COMMIT")
                        classified["uses"] = self._grant_use_count_unlocked(tenant, grant_id)
                        return classified

                # Status gate under the same lock (revocation / withdrawal / supersession).
                status_rows = self._conn.execute(
                    "SELECT event_json FROM ledger_events WHERE tenant_id = ?",
                    (tenant,),
                ).fetchall()
                for row in status_rows:
                    ev = json.loads(row["event_json"])
                    if ev.get("grant_id") != grant_id:
                        continue
                    et = ev.get("event_type")
                    if et in ("grant_revoked", "reviewer_withdrawal"):
                        self._conn.execute("ROLLBACK")
                        return {
                            "consumed": False,
                            "uses": self._grant_use_count_unlocked(tenant, grant_id),
                            "code": "grant_revoked",
                            "reason": "Grant revoked per ledger",
                        }
                    if et == "grant_superseded":
                        self._conn.execute("ROLLBACK")
                        return {
                            "consumed": False,
                            "uses": self._grant_use_count_unlocked(tenant, grant_id),
                            "code": "grant_superseded",
                            "reason": "Grant superseded per ledger",
                        }

                uses = self._grant_use_count_unlocked(tenant, grant_id)
                if max_uses is not None and uses >= int(max_uses):
                    self._conn.execute("ROLLBACK")
                    return {
                        "consumed": False,
                        "uses": uses,
                        "code": "cardinality_exhausted",
                        "reason": "Grant cardinality exhausted",
                    }

                now = _utc_now()
                use_outbox = bool(
                    enqueue_outbox
                    and self._delivering
                    and self._delivering.remote_sinks
                )
                meta = dict(metadata or {})
                if action_hash:
                    meta.setdefault("action_hash", action_hash)
                event: dict[str, Any] = {
                    "event_id": new_event_id(),
                    "timestamp": now,
                    "event_type": EVENT_RUNTIME_CONSUME,
                    "tenant_id": tenant,
                    "previous_event_hash": self._last_hash_unlocked(tenant),
                    "delivery_state": "pending" if use_outbox else "delivered",
                    "grant_id": grant_id,
                }
                if actor_id:
                    event["actor_id"] = actor_id
                if action_hash:
                    event["action_hash"] = action_hash
                if action_chain_id:
                    event["action_chain_id"] = action_chain_id
                if meta:
                    event["metadata"] = meta
                event = attach_hash(event, "event_hash")
                try:
                    self._conn.execute(
                        "INSERT INTO ledger_events "
                        "(event_id, tenant_id, event_type, event_json, event_hash, "
                        "previous_event_hash, idempotency_key, grant_id, action_hash, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            event["event_id"],
                            tenant,
                            EVENT_RUNTIME_CONSUME,
                            json.dumps(event, sort_keys=True),
                            event["event_hash"],
                            event["previous_event_hash"],
                            idempotency_key,
                            grant_id,
                            action_hash,
                            now,
                        ),
                    )
                except sqlite3.IntegrityError:
                    # Concurrent retry raced into the unique consume index.
                    # SQLite aborts the failed statement — roll back, then re-read.
                    self._conn.execute("ROLLBACK")
                    if not idempotency_key:
                        raise
                    raced = self._conn.execute(
                        "SELECT event_json, action_hash FROM ledger_events "
                        "WHERE tenant_id = ? AND grant_id = ? AND idempotency_key = ? "
                        "AND event_type IN ('grant_used', 'runtime_consume')",
                        (tenant, grant_id, idempotency_key),
                    ).fetchone()
                    if raced is None:
                        raise
                    raced_event = json.loads(raced["event_json"])
                    if raced["action_hash"] and not raced_event.get("action_hash"):
                        raced_event["action_hash"] = raced["action_hash"]
                    classified = resolve_consume_idempotency(
                        existing_event=raced_event,
                        action_hash=action_hash,
                    )
                    assert classified is not None
                    classified["uses"] = self._grant_use_count_unlocked(tenant, grant_id)
                    return classified
                if use_outbox:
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
                return {
                    "consumed": True,
                    "uses": uses + 1,
                    "event": event,
                    "idempotent_replay": False,
                }
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def _grant_use_count_unlocked(self, tenant: str, grant_id: str) -> int:
        rows = self._conn.execute(
            "SELECT event_json FROM ledger_events "
            "WHERE tenant_id = ? AND event_type IN ('grant_used', 'runtime_consume')",
            (tenant,),
        ).fetchall()
        return sum(
            1
            for row in rows
            if json.loads(row["event_json"]).get("grant_id") == grant_id
        )

    def grant_used(self, grant_id: str) -> bool:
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
        if maximum_uses is None:
            loaded = self.load_auth_artifact(grant_id, artifact_type="grant")
            if isinstance(loaded, dict):
                maximum_uses = maximum_uses_from_grant(loaded)
        # Prefer seq from SQL for last_use_sequence accuracy.
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, event_json FROM ledger_events WHERE tenant_id = ? "
                "ORDER BY seq",
                (self.tenant_id,),
            ).fetchall()
        events: list[dict[str, Any]] = []
        sequences: list[int | None] = []
        for row in rows:
            event = json.loads(row["event_json"])
            if event.get("grant_id") != grant_id:
                continue
            events.append(event)
            sequences.append(int(row["seq"]))
        return build_grant_status(
            grant_id,
            events,
            maximum_uses=maximum_uses,
            sequences=sequences,
        )
