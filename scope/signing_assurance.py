"""Signing assurance levels (SAL) for decision and grant provenance."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from scope.errors import GrantValidationError, ScopeValidationError
from scope.signing import Signer, verify_artifact_signature

logger = logging.getLogger(__name__)

SAL0 = "SAL0"
SAL1 = "SAL1"
SAL2 = "SAL2"
SAL3 = "SAL3"
SAL4 = "SAL4"

SAL_RANK = {SAL0: 0, SAL1: 1, SAL2: 2, SAL3: 3, SAL4: 4}


def load_minimum_signing_assurance(policy_dir: str | Path) -> dict[str, Any]:
    path = Path(policy_dir) / "minimum_signing_assurance.yaml"
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def resolve_signing_assurance_level_verified(
    artifact: dict[str, Any],
    *,
    provider_name: str | None = None,
    reviewer_id: str | None = None,
    signature_verified: bool = False,
    registry_bound: bool = False,
    kms_attestation_verified: bool = False,
) -> str:
    """
    Compute SAL only after cryptographic verification succeeds.

    Never trust a stored ``signing_assurance_level`` field as evidence.
    KMS/HSM (SAL4) requires local signature verification plus attestation.
    """
    signature_field = "decision_signature" if "decision_id" in artifact else "grant_signature"
    if not artifact.get(signature_field) or not signature_verified:
        return SAL0

    normalized_provider = (provider_name or "").lower().replace("-", "_")
    if normalized_provider in ("hsm", "kms", "hsm_kms", "kms_sign"):
        if kms_attestation_verified or registry_bound:
            return SAL4
        # Verified local reference KMS path without attestation is SAL3 ceiling
        return SAL3

    if normalized_provider in ("registry", "registry_key") or registry_bound:
        rid = reviewer_id or (artifact.get("reviewer") or {}).get("reviewer_id")
        ref = artifact.get("reviewer_public_key_ref")
        if rid and ref:
            return SAL3
        return SAL1

    if normalized_provider in ("env", "env_key"):
        emit_env_key_warning()
        return SAL2

    return SAL1


def resolve_signing_assurance_level(
    artifact: dict[str, Any],
    *,
    provider_name: str | None = None,
    reviewer_id: str | None = None,
) -> str:
    """
    Infer SAL from artifact signatures and signing provider metadata.

    Prefer ``resolve_signing_assurance_level_verified`` after cryptographic checks.
    Stored provenance SAL is ignored as authoritative evidence.
    """
    signature_field = "decision_signature" if "decision_id" in artifact else "grant_signature"
    hash_field = "decision_hash" if signature_field == "decision_signature" else "grant_hash"

    if not artifact.get(signature_field):
        return SAL0

    normalized_provider = (provider_name or "").lower().replace("-", "_")
    verified = False
    attestation_ok = False
    if artifact.get(signature_field) and artifact.get("reviewer_public_key_ref"):
        from scope.signing import Ed25519PublicVerifier

        try:
            key_ref = str(artifact["reviewer_public_key_ref"])
            key_path = Path(key_ref)
            if key_path.suffix == ".pub" and key_path.exists():
                verifier = Ed25519PublicVerifier(key_path, public_key_ref=key_ref)
                verified = verify_artifact_signature(
                    artifact,
                    verifier,
                    hash_field=hash_field,
                    signature_field=signature_field,
                )
        except Exception:
            verified = False

    if normalized_provider in ("hsm", "kms", "hsm_kms", "kms_sign"):
        try:
            from scope.kms_attestation import verify_kms_attestation

            key_id = str(
                (artifact.get("provenance") or {}).get("signing_key_id")
                or str(artifact.get("reviewer_public_key_ref") or "").removeprefix("kms:")
            )
            if key_id:
                verify_kms_attestation(
                    key_id=key_id,
                    provider=normalized_provider,
                    public_key_ref=str(artifact.get("reviewer_public_key_ref") or f"kms:{key_id}"),
                )
                attestation_ok = True
        except Exception:
            attestation_ok = False

    return resolve_signing_assurance_level_verified(
        artifact,
        provider_name=provider_name,
        reviewer_id=reviewer_id,
        signature_verified=verified,
        registry_bound=normalized_provider in ("registry", "registry_key"),
        kms_attestation_verified=attestation_ok,
    )

def emit_env_key_warning() -> None:
    logger.warning(
        "EnvKeyProvider signing: private key path from environment poses operational risk. "
        "Use HSM/KMS (SAL4) or registry-bound keys (SAL3) for production."
    )


def check_minimum_signing_assurance(
    level: str,
    policy_dir: str | Path,
    *,
    approved_scope: str | None = None,
    production: bool | None = None,
) -> None:
    """Enforce minimum SAL from policy for grant issuance."""
    from scope.config import is_production_mode

    cfg = load_minimum_signing_assurance(policy_dir)
    if production is None:
        production = is_production_mode()
    if not production and not cfg.get("enforce_in_development"):
        return

    minimum = str(cfg.get("minimum_level", SAL1))
    high_risk_scopes = cfg.get("high_risk_scopes") or []
    if approved_scope and approved_scope in high_risk_scopes:
        minimum = str(cfg.get("high_risk_minimum_level", SAL3))

    if SAL_RANK.get(level, 0) < SAL_RANK.get(minimum, 1):
        raise GrantValidationError(
            f"Signing assurance {level} below required minimum {minimum} "
            f"for scope {approved_scope or 'grant'}"
        )


def merge_signing_provenance(
    artifact: dict[str, Any],
    level: str,
) -> dict[str, Any]:
    provenance = dict(artifact.get("provenance") or {})
    provenance["signing_assurance_level"] = level
    result = dict(artifact)
    result["provenance"] = provenance
    return result


class HsmKmsSigningProvider:
    """
    Legacy alias for KMS signing interface (SAL4).

    Prefer ``scope.signing_providers.KmsSigningProvider`` with ``--signing-provider kms``.
    """

    def __init__(self, endpoint: str | None = None) -> None:
        from scope.signing_providers import KmsSigningProvider

        self._provider = KmsSigningProvider(endpoint=endpoint)

    def get_signer(self, *, reviewer_id: str | None = None) -> Any:
        return self._provider.get_signer(reviewer_id=reviewer_id)


class KmsHttpSigner(Signer):
    """HTTP KMS boundary signer (institutional reference)."""

    ALGORITHM = "kms_ed25519"

    def __init__(
        self,
        *,
        endpoint: str,
        key_id: str,
        public_key_path: str | Path | None = None,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.key_id = key_id
        self._public_key_ref = f"kms:{self.key_id}"
        import os

        ref = public_key_path or os.environ.get("SCOPE_KMS_PUBLIC_KEY_PATH")
        self.public_key_path = Path(ref) if ref else None

    def public_key_ref(self) -> str:
        return self._public_key_ref

    def sign(self, payload: dict[str, Any], hash_field: str) -> str:
        import base64
        import json
        import urllib.error
        import urllib.request

        if hash_field not in payload:
            raise ScopeValidationError(f"Missing {hash_field} for KMS signing")
        digest = payload[hash_field].removeprefix("sha256:")
        body = json.dumps(
            {"key_id": self.key_id, "message_hash": digest},
            sort_keys=True,
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.endpoint}/sign",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise ScopeValidationError(f"KMS sign request failed: {exc}") from exc
        signature_b64 = data.get("signature_b64") or data.get("signature")
        if not signature_b64:
            raise ScopeValidationError("KMS response missing signature field")
        if all(c in "0123456789abcdef" for c in str(signature_b64).lower()):
            return base64.b64encode(bytes.fromhex(str(signature_b64))).decode("ascii")
        return str(signature_b64)

    def verify(
        self,
        payload: dict[str, Any],
        hash_field: str,
        signature: str,
        public_key_ref: str,
    ) -> bool:
        """
        Locally verify a KMS-produced signature using the published public key.

        Requires ``SCOPE_KMS_PUBLIC_KEY_PATH`` (or ``public_key_path`` on the instance)
        so SAL4 claims are backed by cryptographic verification, not trust-on-first-use.
        """
        import base64
        import os

        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if public_key_ref != self._public_key_ref and not str(public_key_ref).startswith("kms:"):
            return False
        if hash_field not in payload:
            return False

        pub_path = getattr(self, "public_key_path", None) or os.environ.get(
            "SCOPE_KMS_PUBLIC_KEY_PATH"
        )
        if not pub_path:
            raise ScopeValidationError(
                "KMS verify requires SCOPE_KMS_PUBLIC_KEY_PATH for local signature verification"
            )
        pem = Path(pub_path).read_bytes()
        key = serialization.load_pem_public_key(pem)
        if not isinstance(key, Ed25519PublicKey):
            raise ScopeValidationError("KMS public key must be Ed25519")
        digest = payload[hash_field].removeprefix("sha256:")
        try:
            key.verify(base64.b64decode(signature), bytes.fromhex(digest))
            return True
        except (InvalidSignature, ValueError):
            return False
