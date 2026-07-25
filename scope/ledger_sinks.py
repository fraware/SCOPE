"""Ledger sink adapters for local and remote append-only event streams."""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from enum import Enum
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_SPOOL_DIR = Path(".scope/ledger_spool")


class LedgerDeliveryMode(str, Enum):
    BEST_EFFORT = "best_effort"
    AT_LEAST_ONCE = "at_least_once"
    FAIL_CLOSED = "fail_closed"


def resolve_delivery_mode(config_value: str | None = None) -> LedgerDeliveryMode:
    raw = config_value or os.environ.get("SCOPE_LEDGER_DELIVERY_MODE", "best_effort")
    normalized = raw.lower().replace("-", "_")
    try:
        return LedgerDeliveryMode(normalized)
    except ValueError:
        logger.warning("Unknown SCOPE_LEDGER_DELIVERY_MODE=%s; using best_effort", raw)
        return LedgerDeliveryMode.BEST_EFFORT


class LedgerSink(ABC):
    """Append-only sink for ledger events."""

    @abstractmethod
    def append(self, event: dict[str, Any], *, fail_closed: bool = False) -> str | None:
        """Persist a single ledger event; return delivery_state when tracked."""

    @property
    def is_remote(self) -> bool:
        return False


class LocalJsonlSink(LedgerSink):
    """Append events to a local JSONL file (default behavior)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def append(self, event: dict[str, Any], *, fail_closed: bool = False) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, sort_keys=True) + "\n")
        return None


class RemoteHttpSink(LedgerSink):
    """POST ledger events to a remote append endpoint."""

    def __init__(
        self,
        url: str,
        *,
        token: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.token = token
        self.timeout = timeout

    @property
    def is_remote(self) -> bool:
        return True

    def append(self, event: dict[str, Any], *, fail_closed: bool = False) -> None:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        body = json.dumps(event, sort_keys=True).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            if resp.status >= 400:
                raise urllib.error.URLError(f"HTTP {resp.status}")
        return None


class LedgerSpool:
    """Local spool for at-least-once remote ledger delivery."""

    def __init__(self, spool_dir: str | Path | None = None) -> None:
        self.spool_dir = Path(spool_dir or DEFAULT_SPOOL_DIR)
        self.spool_dir.mkdir(parents=True, exist_ok=True)

    def spool(self, event: dict[str, Any]) -> Path:
        event_id = str(event.get("event_id", "unknown"))
        path = self.spool_dir / f"{event_id}.json"
        with path.open("w", encoding="utf-8") as fh:
            json.dump(event, fh, indent=2, sort_keys=True)
            fh.write("\n")
        return path

    def pending_events(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for path in sorted(self.spool_dir.glob("SCOPE-EVT-*.json")):
            with path.open(encoding="utf-8") as fh:
                events.append(json.load(fh))
        return events

    def remove(self, event_id: str) -> None:
        path = self.spool_dir / f"{event_id}.json"
        if path.is_file():
            path.unlink()


def authoritative_remote_required() -> bool:
    """Institutional profile: grant/revoke paths require verified remote delivery."""
    return os.environ.get("SCOPE_LEDGER_AUTHORITATIVE_REMOTE", "").lower() in (
        "1",
        "true",
        "yes",
    )


class DeliveringSink(LedgerSink):
    """Wrap sinks with delivery semantics and spool/retry support."""

    def __init__(
        self,
        sinks: list[LedgerSink],
        *,
        mode: LedgerDeliveryMode | None = None,
        spool: LedgerSpool | None = None,
        authoritative_remote: bool | None = None,
    ) -> None:
        self.local_sinks = [s for s in sinks if not s.is_remote]
        self.remote_sinks = [s for s in sinks if s.is_remote]
        self.mode = mode or resolve_delivery_mode()
        self.spool = spool or LedgerSpool()
        self.authoritative_remote = (
            authoritative_remote_required()
            if authoritative_remote is None
            else authoritative_remote
        )

    def deliver_remote(self, event: dict[str, Any], *, fail_closed: bool = False) -> str:
        """Attempt remote delivery; return final delivery_state without writing locally."""
        require_remote = fail_closed or (
            self.authoritative_remote and is_high_risk_ledger_event(
                str(event.get("event_type") or ""),
                event.get("metadata") if isinstance(event.get("metadata"), dict) else None,
            )
        )
        if not self.remote_sinks:
            if require_remote and self.authoritative_remote:
                raise LedgerDeliveryError(
                    "Authoritative remote ledger required but no remote sinks configured "
                    f"for {event.get('event_type')}"
                )
            return "delivered"

        remote_ok = True
        for sink in self.remote_sinks:
            try:
                sink.append(event)
            except (urllib.error.URLError, OSError, LedgerDeliveryError) as exc:
                remote_ok = False
                logger.warning("Remote ledger sink failed: %s", exc)

        if remote_ok:
            return "delivered"

        if self.mode == LedgerDeliveryMode.BEST_EFFORT and not require_remote:
            return "failed"

        if self.mode == LedgerDeliveryMode.AT_LEAST_ONCE and not require_remote:
            self.spool.spool(event)
            return "spooled"

        if (self.mode == LedgerDeliveryMode.FAIL_CLOSED and fail_closed) or require_remote:
            raise LedgerDeliveryError(
                f"Remote ledger delivery failed in fail_closed mode for {event.get('event_type')}"
            )

        return "failed"

    def append(self, event: dict[str, Any], *, fail_closed: bool = False) -> str:
        for sink in self.local_sinks:
            sink.append(event)
        state = self.deliver_remote(event, fail_closed=fail_closed)
        event["delivery_state"] = state
        return state

    def retry_spooled(self) -> int:
        delivered = 0
        for event in self.spool.pending_events():
            event_id = str(event.get("event_id", ""))
            ok = True
            for sink in self.remote_sinks:
                try:
                    sink.append(event)
                except (urllib.error.URLError, OSError):
                    ok = False
            if ok:
                self.spool.remove(event_id)
                delivered += 1
        return delivered


class LedgerDeliveryError(Exception):
    """Ledger event could not be delivered under fail_closed policy."""


class MultiSink(LedgerSink):
    """Fan-out to multiple sinks; local chain verification remains authoritative."""

    def __init__(self, sinks: list[LedgerSink]) -> None:
        self.sinks = sinks

    def append(self, event: dict[str, Any], *, fail_closed: bool = False) -> None:
        for sink in self.sinks:
            sink.append(event, fail_closed=fail_closed)


class LocalAppendSink(LedgerSink):
    """
    Local append-only file sink.

    This is NOT WORM storage. It provides best-effort append semantics without
    object-lock or retention enforcement. Prefer ``S3ObjectLockWormSink`` for
    true WORM claims.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._seq = 0
        if self.path.is_file():
            self._seq = sum(1 for _ in self.path.open(encoding="utf-8"))

    def append(self, event: dict[str, Any], *, fail_closed: bool = False) -> str | None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        record = dict(event)
        self._seq += 1
        record["local_append_seq"] = self._seq
        record["local_append_ack"] = True
        # Legacy field names retained for adapter compatibility (not a WORM claim).
        record["worm_seq"] = self._seq
        record["worm_ack"] = True
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        return "local_append_ack"


# Backward-compatible alias — do not market as WORM.
WormSink = LocalAppendSink


class S3ObjectLockWormSink(LedgerSink):
    """
    Production-grade reference WORM adapter using S3 Object Lock.

    What this verifies in-process:
    - ``put_object`` is invoked with ObjectLockMode + RetainUntilDate
    - Optional legal hold via ``put_object_legal_hold``
    - Retention is confirmed with ``get_object_retention`` (fail-closed when
      confirmation is required and lock is absent/mismatched)

    What still requires live AWS:
    - Bucket Object Lock enablement at creation time
    - IAM permissions and regional Object Lock API behavior
    - COMPLIANCE-mode immutability against privileged delete
    """

    def __init__(
        self,
        *,
        bucket: str,
        prefix: str = "scope-ledger/",
        region: str | None = None,
        mode: str = "COMPLIANCE",
        retain_days: int = 365,
        legal_hold: bool = False,
        confirm_lock: bool = True,
        client: Any | None = None,
    ) -> None:
        self.bucket = bucket
        self.prefix = prefix.rstrip("/") + "/"
        self.region = region or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
        self.mode = mode.upper()
        if self.mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ValueError(f"Invalid Object Lock mode: {self.mode}")
        self.retain_days = retain_days
        self.legal_hold = legal_hold or os.environ.get(
            "SCOPE_LEDGER_S3_WORM_LEGAL_HOLD", ""
        ).lower() in ("1", "true", "yes")
        self.confirm_lock = confirm_lock
        self._client = client

    @property
    def is_remote(self) -> bool:
        return True

    def _s3_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import boto3
        except ImportError as exc:
            raise urllib.error.URLError(
                "boto3 is required for S3ObjectLockWormSink"
            ) from exc
        return boto3.client("s3", region_name=self.region)

    def append(self, event: dict[str, Any], *, fail_closed: bool = False) -> str | None:
        from datetime import datetime, timedelta, timezone

        client = self._s3_client()
        event_id = str(event.get("event_id", "unknown"))
        key = f"{self.prefix}{event_id}.json"
        body = json.dumps(event, sort_keys=True).encode("utf-8")
        retain_until = datetime.now(timezone.utc) + timedelta(days=self.retain_days)
        try:
            client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=body,
                ContentType="application/json",
                ObjectLockMode=self.mode,
                ObjectLockRetainUntilDate=retain_until,
            )
            if self.legal_hold:
                client.put_object_legal_hold(
                    Bucket=self.bucket,
                    Key=key,
                    LegalHold={"Status": "ON"},
                )
            if self.confirm_lock:
                retention = client.get_object_retention(Bucket=self.bucket, Key=key)
                mode = (
                    (retention or {}).get("Retention", {}).get("Mode")
                    if isinstance(retention, dict)
                    else None
                )
                if mode != self.mode:
                    raise urllib.error.URLError(
                        f"S3 Object Lock confirmation failed: expected mode {self.mode}, got {mode}"
                    )
        except urllib.error.URLError:
            raise
        except Exception as exc:
            raise urllib.error.URLError(f"S3 Object Lock put failed: {exc}") from exc
        event["worm_backend"] = "s3_object_lock"
        event["worm_object_key"] = key
        event["worm_object_lock_mode"] = self.mode
        event["worm_retain_until"] = retain_until.isoformat().replace("+00:00", "Z")
        event["worm_legal_hold"] = bool(self.legal_hold)
        event["worm_lock_confirmed"] = bool(self.confirm_lock)
        return "worm_object_lock_ack"


class VerifiedRemoteSink(LedgerSink):
    """
    Remote append sink with cryptographic acknowledgment verification.

    Presence of ack fields is insufficient. Verification requires:
    - event/batch digest bound to the submitted event (exact match or Merkle proof)
    - signed payload covering digest, merkle_root, signer key id, timestamp, sequence
    - Ed25519 signature over the canonical ack payload
    - optional sequence monotonicity / replay rejection when ``seen_sequences`` provided
    """

    def __init__(
        self,
        url: str,
        *,
        token: str | None = None,
        timeout: float = 10.0,
        verify_merkle: bool = True,
        verification_public_key_path: str | Path | None = None,
        seen_sequences: set[int] | None = None,
    ) -> None:
        self.url = url
        self.token = token
        self.timeout = timeout
        self.verify_merkle = verify_merkle
        self.verification_public_key_path = (
            Path(verification_public_key_path)
            if verification_public_key_path
            else (
                Path(os.environ["SCOPE_LEDGER_REMOTE_VERIFY_KEY"])
                if os.environ.get("SCOPE_LEDGER_REMOTE_VERIFY_KEY")
                else None
            )
        )
        self._seen_sequences: set[int] = seen_sequences if seen_sequences is not None else set()
        self._last_sequence: int | None = None

    @property
    def is_remote(self) -> bool:
        return True

    def _normalize_ack(self, ack: dict[str, Any]) -> dict[str, Any]:
        normalized = dict(ack)
        if "event_digest" not in normalized and "batch_digest" in normalized:
            normalized["event_digest"] = normalized["batch_digest"]
        if "merkle_root" not in normalized and normalized.get("signed_batch_root"):
            normalized["merkle_root"] = normalized["signed_batch_root"]
        return normalized

    def _cryptographically_verify_ack(self, event: dict[str, Any], ack: dict[str, Any]) -> None:
        """Presence of fields is not verification — require cryptographic checks."""
        from scope.merkle import verify_merkle_inclusion

        ack = self._normalize_ack(ack)
        required = (
            "event_digest",
            "merkle_root",
            "remote_signer_key_id",
            "signature",
            "timestamp",
            "sequence",
        )
        missing = [f for f in required if ack.get(f) in (None, "")]
        if missing:
            raise urllib.error.URLError(
                f"Remote ledger ack missing required fields for verification: {missing}"
            )

        event_hash = str(event.get("event_hash") or "")
        digest = str(ack["event_digest"])
        digest_norm = digest if digest.startswith("sha256:") else f"sha256:{digest}"
        event_norm = event_hash if event_hash.startswith("sha256:") else (
            f"sha256:{event_hash}" if event_hash else ""
        )
        inclusion = ack.get("merkle_inclusion_proof") or ack.get("inclusion_proof")
        if digest_norm == event_norm:
            # Single-event ack: leaf may equal merkle root, or proof proves inclusion
            if not verify_merkle_inclusion(
                leaf_digest=digest_norm,
                merkle_root=str(ack["merkle_root"]),
                proof=inclusion if isinstance(inclusion, list) else None,
            ):
                raise urllib.error.URLError(
                    "Remote ack Merkle root does not commit to event_digest"
                )
        else:
            if not inclusion:
                raise urllib.error.URLError(
                    "Remote ack event_digest does not match event and no inclusion proof provided"
                )
            # Batch ack: prove event_hash is included under merkle_root
            leaf = event_norm or digest_norm
            if not verify_merkle_inclusion(
                leaf_digest=leaf,
                merkle_root=str(ack["merkle_root"]),
                proof=inclusion if isinstance(inclusion, list) else None,
            ):
                raise urllib.error.URLError(
                    "Remote ack Merkle inclusion proof failed for submitted event"
                )

        try:
            sequence = int(ack["sequence"])
        except (TypeError, ValueError) as exc:
            raise urllib.error.URLError("Remote ack sequence must be an integer") from exc
        if sequence in self._seen_sequences:
            raise urllib.error.URLError(
                f"Remote ledger ack sequence replay detected: {sequence}"
            )
        if self._last_sequence is not None and sequence <= self._last_sequence:
            raise urllib.error.URLError(
                f"Remote ledger ack sequence not monotonic: {sequence} <= {self._last_sequence}"
            )

        if self.verification_public_key_path and self.verification_public_key_path.is_file():
            import base64

            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            from scope.hash import canonical_json

            pem = self.verification_public_key_path.read_bytes()
            key = serialization.load_pem_public_key(pem)
            if not isinstance(key, Ed25519PublicKey):
                raise urllib.error.URLError("Remote verify key must be Ed25519")
            payload = canonical_json(
                {
                    "event_digest": ack["event_digest"],
                    "merkle_root": ack["merkle_root"],
                    "remote_signer_key_id": ack["remote_signer_key_id"],
                    "timestamp": ack["timestamp"],
                    "sequence": sequence,
                }
            ).encode("utf-8")
            try:
                key.verify(base64.b64decode(str(ack["signature"])), payload)
            except (InvalidSignature, ValueError) as exc:
                raise urllib.error.URLError(
                    "Remote ledger ack signature verification failed"
                ) from exc
        elif self.verify_merkle:
            raise urllib.error.URLError(
                "Verified remote ledger requires SCOPE_LEDGER_REMOTE_VERIFY_KEY "
                "for cryptographic acknowledgment checks"
            )

        self._seen_sequences.add(sequence)
        self._last_sequence = sequence

    def append(self, event: dict[str, Any], *, fail_closed: bool = False) -> str | None:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        body = json.dumps(event, sort_keys=True).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            if resp.status >= 400:
                raise urllib.error.URLError(f"HTTP {resp.status}")
            ack_raw = resp.read().decode("utf-8")
        if not ack_raw.strip():
            raise urllib.error.URLError("Remote ledger ack empty")
        ack = json.loads(ack_raw)
        if self.verify_merkle:
            self._cryptographically_verify_ack(event, ack)
        event["remote_ack"] = ack
        return "verified_remote_ack"


LIFECYCLE_OUTBOX_EVENTS = frozenset(
    {
        "grant_issued",
        "grant_used",
        "runtime_consume",
        "runtime_preflight",
        "runtime_blocked",
        "revocation_status_observed",
        "grant_revoked",
        "grant_expired",
        "grant_superseded",
        "reviewer_withdrawal",
        "runtime_violation",
        "runtime_scope_violation",
        "runtime_scope_violation_attempted",
    }
)


def is_high_risk_ledger_event(event_type: str, metadata: dict[str, Any] | None = None) -> bool:
    meta = metadata or {}
    if event_type in LIFECYCLE_OUTBOX_EVENTS:
        return True
    if event_type == "decision_submitted":
        approved = meta.get("approved_scope")
        if approved and approved != "clarification_only":
            return True
        decision_type = meta.get("decision_type")
        if decision_type in ("approve", "approve_narrower_scope"):
            approved_scope = meta.get("approved_scope")
            if approved_scope and approved_scope != "clarification_only":
                return True
    return False


def build_ledger_sinks(
    local_path: str | Path | None,
    *,
    delivery_mode: LedgerDeliveryMode | None = None,
) -> list[LedgerSink]:
    """Build sink list from environment and local path."""
    sinks: list[LedgerSink] = []
    if local_path:
        sinks.append(LocalJsonlSink(local_path))
    remote_url = os.environ.get("SCOPE_LEDGER_REMOTE_URL")
    if remote_url:
        token = os.environ.get("SCOPE_LEDGER_REMOTE_TOKEN")
        verified = os.environ.get("SCOPE_LEDGER_VERIFIED_REMOTE", "").lower() in (
            "1",
            "true",
            "yes",
        )
        if verified:
            sinks.append(VerifiedRemoteSink(remote_url, token=token))
        else:
            sinks.append(RemoteHttpSink(remote_url, token=token))
    worm_path = os.environ.get("SCOPE_LEDGER_WORM_PATH") or os.environ.get(
        "SCOPE_LEDGER_LOCAL_APPEND_PATH"
    )
    if worm_path:
        sinks.append(LocalAppendSink(worm_path))
    s3_bucket = os.environ.get("SCOPE_LEDGER_S3_WORM_BUCKET")
    if s3_bucket:
        sinks.append(
            S3ObjectLockWormSink(
                bucket=s3_bucket,
                prefix=os.environ.get("SCOPE_LEDGER_S3_WORM_PREFIX", "scope-ledger/"),
                mode=os.environ.get("SCOPE_LEDGER_S3_WORM_MODE", "COMPLIANCE"),
                retain_days=int(os.environ.get("SCOPE_LEDGER_S3_WORM_RETAIN_DAYS", "365")),
            )
        )
    return sinks


def build_delivering_sink(
    local_path: str | Path | None,
    *,
    delivery_mode: LedgerDeliveryMode | None = None,
    spool_dir: str | Path | None = None,
) -> DeliveringSink | None:
    sinks = build_ledger_sinks(local_path, delivery_mode=delivery_mode)
    if not sinks:
        return None
    return DeliveringSink(
        sinks,
        mode=delivery_mode,
        spool=LedgerSpool(spool_dir),
    )
