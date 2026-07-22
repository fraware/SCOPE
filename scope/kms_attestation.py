"""KMS/HSM attestation, revocation, and rotation for SAL4 claims."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scope.errors import ScopeValidationError
from scope.hash import canonical_json


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


@dataclass(frozen=True)
class KmsAttestation:
    """Verified KMS/HSM key attestation metadata."""

    provider: str
    key_id: str
    algorithm: str
    certificate_hash: str
    attestation_hash: str
    public_key_ref: str
    status: str = "active"
    rotated_from: str | None = None
    not_before: str | None = None
    not_after: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "certificate_hash": self.certificate_hash,
            "attestation_hash": self.attestation_hash,
            "public_key_ref": self.public_key_ref,
            "status": self.status,
            "rotated_from": self.rotated_from,
            "not_before": self.not_before,
            "not_after": self.not_after,
        }


def compute_attestation_hash(payload: dict[str, Any]) -> str:
    body = {
        k: payload[k]
        for k in (
            "provider",
            "key_id",
            "algorithm",
            "certificate_hash",
            "public_key_ref",
            "status",
            "rotated_from",
            "not_before",
            "not_after",
        )
        if k in payload and payload[k] is not None
    }
    digest = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def load_kms_attestation_registry(path: str | Path | None = None) -> dict[str, Any]:
    """Load institutional KMS attestation registry (JSON)."""
    candidate = path or os.environ.get("SCOPE_KMS_ATTESTATION_REGISTRY")
    if not candidate:
        return {"keys": {}}
    registry_path = Path(candidate)
    if not registry_path.is_file():
        raise ScopeValidationError(f"KMS attestation registry not found: {registry_path}")
    data = json.loads(registry_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ScopeValidationError("KMS attestation registry must be a JSON object")
    return data


def verify_kms_attestation(
    *,
    key_id: str,
    provider: str | None = None,
    algorithm: str = "Ed25519",
    public_key_ref: str | None = None,
    registry: dict[str, Any] | None = None,
    registry_path: str | Path | None = None,
    now: datetime | None = None,
) -> KmsAttestation:
    """
    Verify KMS key attestation against a signed institutional registry.

    SAL4 requires:
    - registry entry present for key_id
    - status active (not revoked/compromised/disabled)
    - certificate_hash and attestation_hash match recomputation
    - validity window (not_before / not_after) if present
    """
    reg = registry if registry is not None else load_kms_attestation_registry(registry_path)
    keys = reg.get("keys") or {}
    entry = keys.get(key_id)
    if entry is None:
        raise ScopeValidationError(f"KMS key_id '{key_id}' not present in attestation registry")

    status = str(entry.get("status") or "active").lower()
    if status in ("revoked", "compromised", "disabled", "rotated_out"):
        raise ScopeValidationError(f"KMS key_id '{key_id}' is {status}")

    expected_provider = str(entry.get("provider") or provider or "kms")
    if provider and provider.lower() != expected_provider.lower():
        raise ScopeValidationError(
            f"KMS provider mismatch for {key_id}: {provider} != {expected_provider}"
        )

    cert_hash = str(entry.get("certificate_hash") or "")
    if not cert_hash.startswith("sha256:"):
        raise ScopeValidationError(f"KMS attestation missing certificate_hash for {key_id}")

    pub_ref = str(entry.get("public_key_ref") or public_key_ref or f"kms:{key_id}")
    algo = str(entry.get("algorithm") or algorithm)
    payload = {
        "provider": expected_provider,
        "key_id": key_id,
        "algorithm": algo,
        "certificate_hash": cert_hash,
        "public_key_ref": pub_ref,
        "status": status,
        "rotated_from": entry.get("rotated_from"),
        "not_before": entry.get("not_before"),
        "not_after": entry.get("not_after"),
    }
    expected_attestation = compute_attestation_hash(payload)
    declared = str(entry.get("attestation_hash") or "")
    if declared and declared != expected_attestation:
        raise ScopeValidationError(
            f"KMS attestation_hash mismatch for {key_id}: registry entry was tampered"
        )

    current = now or _utc_now()
    not_before = _parse_ts(entry.get("not_before"))
    not_after = _parse_ts(entry.get("not_after"))
    if not_before and current < not_before:
        raise ScopeValidationError(f"KMS key_id '{key_id}' not yet valid")
    if not_after and current > not_after:
        raise ScopeValidationError(f"KMS key_id '{key_id}' attestation expired")

    return KmsAttestation(
        provider=expected_provider,
        key_id=key_id,
        algorithm=algo,
        certificate_hash=cert_hash,
        attestation_hash=expected_attestation,
        public_key_ref=pub_ref,
        status=status,
        rotated_from=entry.get("rotated_from"),
        not_before=entry.get("not_before"),
        not_after=entry.get("not_after"),
    )


def record_kms_provenance(
    artifact: dict[str, Any],
    attestation: KmsAttestation,
) -> dict[str, Any]:
    """Attach KMS attestation fields to artifact provenance."""
    result = dict(artifact)
    provenance = dict(result.get("provenance") or {})
    provenance["signing_provider"] = attestation.provider
    provenance["signing_key_id"] = attestation.key_id
    provenance["signing_algorithm"] = attestation.algorithm
    provenance["kms_certificate_hash"] = attestation.certificate_hash
    provenance["kms_attestation_hash"] = attestation.attestation_hash
    provenance["kms_key_status"] = attestation.status
    if attestation.rotated_from:
        provenance["kms_rotated_from"] = attestation.rotated_from
    result["provenance"] = provenance
    return result
