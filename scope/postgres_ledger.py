"""PostgreSQL transactional event ledger (institutional reference)."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from scope.errors import LedgerError
from scope.hash import attach_hash, verify_hash
from scope.ids import new_event_id
from scope.ledger_sinks import DeliveringSink, LedgerDeliveryError, is_high_risk_ledger_event


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ledger_events (
    seq BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    event_type TEXT NOT NULL,
    event_json JSONB NOT NULL,
    event_hash TEXT NOT NULL UNIQUE,
    previous_event_hash TEXT NOT NULL,
    idempotency_key TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_ledger_idempotency
    ON ledger_events(tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_pg_ledger_tenant_seq ON ledger_events(tenant_id, seq);

CREATE TABLE IF NOT EXISTS outbox (
    id BIGSERIAL PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS auth_artifacts (
    artifact_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    artifact_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_auth_artifacts_tenant
    ON auth_artifacts(tenant_id, artifact_type);

-- Row-level security: FORCE so even table owners cannot bypass.
ALTER TABLE ledger_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS scope_ledger_tenant_isolation ON ledger_events;
CREATE POLICY scope_ledger_tenant_isolation ON ledger_events
    USING (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

ALTER TABLE outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS scope_outbox_tenant_isolation ON outbox;
CREATE POLICY scope_outbox_tenant_isolation ON outbox
    USING (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

ALTER TABLE auth_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_artifacts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS scope_auth_artifacts_tenant_isolation ON auth_artifacts;
CREATE POLICY scope_auth_artifacts_tenant_isolation ON auth_artifacts
    USING (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
"""


class PostgresScopeLedger:
    """
    Institutional ledger using PostgreSQL transactional sequences and tenant constraints.

    Requires ``psycopg`` (v3) or ``psycopg2``. Connection via ``SCOPE_LEDGER_DATABASE_URL``.
    """

    GENESIS_HASH = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

    def __init__(
        self,
        dsn: str | None = None,
        *,
        tenant_id: str = "default",
        delivering_sink: DeliveringSink | None = None,
    ) -> None:
        if not tenant_id or not str(tenant_id).strip():
            raise LedgerError("PostgresScopeLedger requires a non-empty tenant_id")
        self.dsn = dsn or os.environ.get("SCOPE_LEDGER_DATABASE_URL")
        if not self.dsn:
            raise LedgerError("SCOPE_LEDGER_DATABASE_URL required for PostgresScopeLedger")
        self.tenant_id = str(tenant_id)
        self._delivering = delivering_sink
        self._lock = threading.RLock()
        self._delivery_failures = 0
        self._conn = self._connect(self.dsn)
        self._init_schema()
        self._set_tenant_guc(self.tenant_id)
        self._verify_chain()

    def _set_tenant_guc(self, tenant_id: str) -> None:
        """Bind Postgres RLS session GUC; cannot be bypassed by omitting WHERE."""
        with self._conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_tenant', %s, false)", (tenant_id,))
        self._conn.commit()

    def _bound_tenant(self, tenant_id: str | None) -> str:
        tenant = str(tenant_id or self.tenant_id).strip()
        if not tenant:
            raise LedgerError("tenant_id is required")
        if tenant != self.tenant_id:
            raise LedgerError(
                f"Cross-tenant access denied: ledger bound to '{self.tenant_id}', "
                f"requested '{tenant}'"
            )
        return tenant

    @staticmethod
    def _connect(dsn: str) -> Any:
        try:
            import psycopg

            conn = psycopg.connect(dsn)
            conn.autocommit = False
            return conn
        except ImportError:
            try:
                import psycopg2

                return psycopg2.connect(dsn)
            except ImportError as exc:
                raise LedgerError(
                    "PostgreSQL ledger requires psycopg or psycopg2 to be installed"
                ) from exc

    def _init_schema(self) -> None:
        with self._conn.cursor() as cur:
            cur.execute(SCHEMA_SQL)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @property
    def delivery_failure_count(self) -> int:
        return self._delivery_failures

    def _last_hash_unlocked(self, tenant_id: str) -> str:
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT event_hash FROM ledger_events WHERE tenant_id = %s "
                "ORDER BY seq DESC LIMIT 1",
                (tenant_id,),
            )
            row = cur.fetchone()
        return str(row[0]) if row else self.GENESIS_HASH

    @property
    def last_hash(self) -> str:
        with self._lock:
            return self._last_hash_unlocked(self.tenant_id)

    def _verify_chain(self) -> None:
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT event_json, event_hash, previous_event_hash, tenant_id "
                "FROM ledger_events ORDER BY tenant_id, seq"
            )
            rows = cur.fetchall()
        prev_by_tenant: dict[str, str] = {}
        for event_json, event_hash, prev_hash, tenant in rows:
            tenant_s = str(tenant)
            expected_prev = prev_by_tenant.get(tenant_s, self.GENESIS_HASH)
            if prev_hash != expected_prev:
                raise LedgerError(f"Ledger hash chain broken for tenant {tenant_s}")
            event = event_json if isinstance(event_json, dict) else json.loads(event_json)
            if not verify_hash(event, "event_hash"):
                raise LedgerError(f"Invalid event hash: {event.get('event_id')}")
            if event["event_hash"] != event_hash:
                raise LedgerError("Stored event_hash mismatch")
            prev_by_tenant[tenant_s] = str(event_hash)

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
                self._set_tenant_guc(tenant)
                with self._conn.cursor() as cur:
                    if idempotency_key:
                        cur.execute(
                            "SELECT event_json FROM ledger_events "
                            "WHERE tenant_id = %s AND idempotency_key = %s",
                            (tenant, idempotency_key),
                        )
                        existing = cur.fetchone()
                        if existing:
                            self._conn.commit()
                            payload = existing[0]
                            return payload if isinstance(payload, dict) else json.loads(payload)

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
                            self._conn.rollback()
                            raise LedgerError(str(exc)) from exc
                        event["delivery_state"] = state
                        if state in ("failed", "spooled"):
                            self._delivery_failures += 1
                    else:
                        event["delivery_state"] = "delivered"

                    event = attach_hash(event, "event_hash")
                    cur.execute(
                        "INSERT INTO ledger_events "
                        "(event_id, tenant_id, event_type, event_json, event_hash, "
                        "previous_event_hash, idempotency_key, created_at) "
                        "VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s)",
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
                        cur.execute(
                            "INSERT INTO outbox (event_id, tenant_id, payload_json, created_at) "
                            "VALUES (%s, %s, %s::jsonb, %s)",
                            (
                                event["event_id"],
                                tenant,
                                json.dumps(event, sort_keys=True),
                                event["timestamp"],
                            ),
                        )
                self._conn.commit()
                return event
            except Exception:
                self._conn.rollback()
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
        ledger event, and outbox row (parity with SqliteScopeLedger).
        """
        tenant = self._bound_tenant(tenant_id)
        with self._lock:
            try:
                self._set_tenant_guc(tenant)
                now = _utc_now()
                with self._conn.cursor() as cur:
                    for artifact_type, artifact in (
                        ("decision", decision),
                        ("grant", grant),
                    ):
                        artifact_id = str(
                            artifact.get("decision_id") or artifact.get("grant_id")
                        )
                        cur.execute(
                            "INSERT INTO auth_artifacts "
                            "(artifact_id, tenant_id, artifact_type, artifact_json, created_at) "
                            "VALUES (%s, %s, %s, %s::jsonb, %s) "
                            "ON CONFLICT (artifact_id) DO UPDATE SET "
                            "artifact_json = EXCLUDED.artifact_json, "
                            "artifact_type = EXCLUDED.artifact_type, "
                            "created_at = EXCLUDED.created_at",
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
                        cur.execute(
                            "INSERT INTO auth_artifacts "
                            "(artifact_id, tenant_id, artifact_type, artifact_json, created_at) "
                            "VALUES (%s, %s, %s, %s::jsonb, %s) "
                            "ON CONFLICT (artifact_id) DO UPDATE SET "
                            "artifact_json = EXCLUDED.artifact_json, "
                            "artifact_type = EXCLUDED.artifact_type, "
                            "created_at = EXCLUDED.created_at",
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
                    event = attach_hash(event, "event_hash")
                    cur.execute(
                        "INSERT INTO ledger_events "
                        "(event_id, tenant_id, event_type, event_json, event_hash, "
                        "previous_event_hash, idempotency_key, created_at) "
                        "VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s)",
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
                    cur.execute(
                        "INSERT INTO outbox (event_id, tenant_id, payload_json, created_at) "
                        "VALUES (%s, %s, %s::jsonb, %s)",
                        (
                            event["event_id"],
                            tenant,
                            json.dumps(event, sort_keys=True),
                            now,
                        ),
                    )
                self._conn.commit()
                return event
            except Exception:
                self._conn.rollback()
                raise

    def load_auth_artifact(
        self, artifact_id: str, *, artifact_type: str | None = None
    ) -> dict[str, Any] | None:
        with self._lock:
            self._set_tenant_guc(self.tenant_id)
            with self._conn.cursor() as cur:
                if artifact_type:
                    cur.execute(
                        "SELECT artifact_json FROM auth_artifacts "
                        "WHERE artifact_id = %s AND tenant_id = %s AND artifact_type = %s",
                        (artifact_id, self.tenant_id, artifact_type),
                    )
                else:
                    cur.execute(
                        "SELECT artifact_json FROM auth_artifacts "
                        "WHERE artifact_id = %s AND tenant_id = %s",
                        (artifact_id, self.tenant_id),
                    )
                row = cur.fetchone()
        if not row:
            return None
        payload = row[0]
        return payload if isinstance(payload, dict) else json.loads(payload)

    def events(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        tenant = self._bound_tenant(tenant_id)
        with self._lock:
            self._set_tenant_guc(tenant)
            with self._conn.cursor() as cur:
                cur.execute(
                    "SELECT event_json FROM ledger_events WHERE tenant_id = %s ORDER BY seq",
                    (tenant,),
                )
                rows = cur.fetchall()
        result: list[dict[str, Any]] = []
        for (payload,) in rows:
            result.append(payload if isinstance(payload, dict) else json.loads(payload))
        return result

    def drain_outbox(self, *, limit: int = 100) -> int:
        if not self._delivering or not self._delivering.remote_sinks:
            return 0
        delivered = 0
        with self._lock:
            self._set_tenant_guc(self.tenant_id)
            with self._conn.cursor() as cur:
                cur.execute(
                    "SELECT id, event_id, payload_json FROM outbox "
                    "WHERE tenant_id = %s AND delivered_at IS NULL "
                    "ORDER BY id LIMIT %s",
                    (self.tenant_id, limit),
                )
                rows = cur.fetchall()
                for row_id, _event_id, payload in rows:
                    event = payload if isinstance(payload, dict) else json.loads(payload)
                    try:
                        self._delivering.deliver_remote(event, fail_closed=False)
                    except LedgerDeliveryError:
                        cur.execute(
                            "UPDATE outbox SET attempts = attempts + 1 WHERE id = %s",
                            (row_id,),
                        )
                        continue
                    cur.execute(
                        "UPDATE outbox SET delivered_at = NOW(), attempts = attempts + 1 "
                        "WHERE id = %s",
                        (row_id,),
                    )
                    delivered += 1
            self._conn.commit()
        return delivered

    def events_for_grant(self, grant_id: str) -> list[dict[str, Any]]:
        return [e for e in self.events() if e.get("grant_id") == grant_id]

    def grant_use_count(self, grant_id: str, *, tenant_id: str | None = None) -> int:
        tenant = self._bound_tenant(tenant_id)
        with self._lock:
            self._set_tenant_guc(tenant)
            with self._conn.cursor() as cur:
                cur.execute(
                    "SELECT event_json FROM ledger_events "
                    "WHERE tenant_id = %s AND event_type = 'grant_used'",
                    (tenant,),
                )
                rows = cur.fetchall()
        count = 0
        for (payload,) in rows:
            event = payload if isinstance(payload, dict) else json.loads(payload)
            if event.get("grant_id") == grant_id:
                count += 1
        return count

    def try_consume_grant_use(
        self,
        grant_id: str,
        *,
        max_uses: int | None,
        metadata: dict[str, Any] | None = None,
        tenant_id: str | None = None,
        actor_id: str | None = None,
    ) -> dict[str, Any]:
        """Atomically consume one grant use with SELECT ... FOR UPDATE serialization."""
        tenant = self._bound_tenant(tenant_id)
        with self._lock:
            try:
                self._set_tenant_guc(tenant)
                with self._conn.cursor() as cur:
                    # Serialize consumers for this grant via advisory lock.
                    cur.execute(
                        "SELECT pg_advisory_xact_lock(hashtext(%s))",
                        (f"scope-grant-use:{tenant}:{grant_id}",),
                    )
                    cur.execute(
                        "SELECT event_json FROM ledger_events "
                        "WHERE tenant_id = %s AND event_type = 'grant_used' "
                        "FOR SHARE",
                        (tenant,),
                    )
                    rows = cur.fetchall()
                    uses = 0
                    for (payload,) in rows:
                        event = payload if isinstance(payload, dict) else json.loads(payload)
                        if event.get("grant_id") == grant_id:
                            uses += 1
                    if max_uses is not None and uses >= int(max_uses):
                        self._conn.rollback()
                        return {
                            "consumed": False,
                            "uses": uses,
                            "code": "cardinality_exhausted",
                            "reason": "Grant cardinality exhausted",
                        }

                    now = _utc_now()
                    event = {
                        "event_id": new_event_id(),
                        "timestamp": now,
                        "event_type": "grant_used",
                        "tenant_id": tenant,
                        "previous_event_hash": self._last_hash_unlocked(tenant),
                        "delivery_state": "pending",
                        "grant_id": grant_id,
                    }
                    if actor_id:
                        event["actor_id"] = actor_id
                    if metadata:
                        event["metadata"] = metadata
                    event = attach_hash(event, "event_hash")
                    cur.execute(
                        "INSERT INTO ledger_events "
                        "(event_id, tenant_id, event_type, event_json, event_hash, "
                        "previous_event_hash, idempotency_key, created_at) "
                        "VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s)",
                        (
                            event["event_id"],
                            tenant,
                            "grant_used",
                            json.dumps(event, sort_keys=True),
                            event["event_hash"],
                            event["previous_event_hash"],
                            None,
                            now,
                        ),
                    )
                self._conn.commit()
                return {"consumed": True, "uses": uses + 1, "event": event}
            except Exception:
                self._conn.rollback()
                raise

    def grant_used(self, grant_id: str) -> bool:
        return any(e.get("event_type") == "grant_used" for e in self.events_for_grant(grant_id))

    def grant_revoked(self, grant_id: str) -> bool:
        return any(e.get("event_type") == "grant_revoked" for e in self.events_for_grant(grant_id))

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


def is_postgres_dsn(value: str | None) -> bool:
    if not value:
        return False
    parsed = urlparse(value)
    return parsed.scheme in ("postgres", "postgresql")
