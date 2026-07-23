"""P1-A: signed authorization manifest load/verify at engine startup."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import yaml

from scope.errors import ScopeValidationError
from scope.signing import Ed25519PublicVerifier
from scope.trust_manifest import build_authorization_manifest, sign_manifest


def load_stored_manifest(path: str | Path) -> dict[str, Any]:
    root = Path(path)
    text = root.read_text(encoding="utf-8")
    if root.suffix.lower() in (".yaml", ".yml"):
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ScopeValidationError(f"Authorization manifest at {root} is not an object")
    return data


def load_policy_signing_key_registry(policy_dir: str | Path) -> dict[str, Any]:
    path = Path(policy_dir) / "policy_signing_key_registry.yaml"
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return data if isinstance(data, dict) else {}


def verify_policy_signing_key_status(
    policy_dir: str | Path,
    *,
    key_id: str,
    public_key_path: str | Path,
    require_registry: bool = False,
) -> dict[str, Any]:
    """
    Verify the institutional policy-signing key is registered and active.

    Fail-closed when ``require_registry`` is True and the registry is missing
    or does not contain an active entry for ``key_id``.
    """
    registry = load_policy_signing_key_registry(policy_dir)
    keys = registry.get("keys") or registry.get("policy_signing_keys") or {}
    if not keys:
        if require_registry:
            raise ScopeValidationError(
                "Production/institutional profiles require "
                "policy_signing_key_registry.yaml with an active key entry"
            )
        return {"status": "unregistered", "key_id": key_id}

    entry = keys.get(key_id)
    if entry is None:
        # Allow lookup by matching public_key_ref / public_key_file.
        for kid, candidate in keys.items():
            if not isinstance(candidate, dict):
                continue
            if str(candidate.get("public_key_ref") or "") == key_id:
                entry = candidate
                key_id = str(kid)
                break
            pub_file = candidate.get("public_key_file")
            if pub_file and Path(str(pub_file)).resolve() == Path(public_key_path).resolve():
                entry = candidate
                key_id = str(kid)
                break
    if entry is None:
        raise ScopeValidationError(
            f"Policy signing key '{key_id}' is not present in "
            "policy_signing_key_registry.yaml"
        )
    status = str(entry.get("status", "active")).lower()
    if status in ("revoked", "disabled", "compromised", "expired"):
        raise ScopeValidationError(
            f"Policy signing key '{key_id}' has status '{status}'"
        )
    expected_ref = entry.get("public_key_ref")
    if expected_ref and expected_ref != key_id and key_id not in keys:
        # key_id was remapped via file match; ensure PEM matches declared ref when present.
        verifier = Ed25519PublicVerifier(public_key_path)
        if expected_ref != verifier.public_key_ref():
            raise ScopeValidationError(
                f"Policy signing key file does not match registry public_key_ref "
                f"{expected_ref}"
            )
    return {"status": status or "active", "key_id": key_id, "entry": entry}


def verify_startup_authorization_manifest(
    policy_dir: str | Path,
    *,
    stored_manifest_path: str | Path | None = None,
    public_key_path: str | Path | None = None,
    require_signature: bool = False,
    require_key_registry: bool | None = None,
) -> dict[str, Any]:
    """
    Rebuild, compare, verify signature, and check signing-key status.

    Refuses startup (raises ScopeValidationError) on any mismatch when
    ``require_signature`` is True.
    """
    rebuilt = build_authorization_manifest(policy_dir)
    rebuilt_hash = str(rebuilt.get("manifest_hash") or "")

    if stored_manifest_path is None:
        if require_signature:
            raise ScopeValidationError(
                "Signed authorization manifest required at startup but no "
                "stored manifest path was configured "
                "(set SCOPE_AUTHORIZATION_MANIFEST_PATH)"
            )
        return rebuilt

    stored = load_stored_manifest(stored_manifest_path)
    stored_hash = str(stored.get("manifest_hash") or "")
    if not stored_hash:
        raise ScopeValidationError("Stored authorization manifest missing manifest_hash")
    if stored_hash != rebuilt_hash:
        raise ScopeValidationError(
            f"Authorization manifest hash mismatch: stored={stored_hash} "
            f"rebuilt={rebuilt_hash}"
        )

    signature = stored.get("manifest_signature")
    if require_signature or signature:
        if not signature:
            raise ScopeValidationError("Authorization manifest signature missing")
        key_path = public_key_path or stored.get("manifest_signature_public_key_path")
        if not key_path:
            raise ScopeValidationError(
                "Cannot verify authorization manifest: public key path required "
                "(SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY)"
            )
        key_id = str(
            stored.get("manifest_signature_key_id")
            or stored.get("manifest_signing_key_id")
            or ""
        )
        verifier = Ed25519PublicVerifier(key_path)
        pem_ref = verifier.public_key_ref()
        if key_id and key_id != pem_ref:
            raise ScopeValidationError(
                f"Authorization manifest key id {key_id} does not match "
                f"public key {pem_ref}"
            )
        if not verifier.verify(stored, "manifest_hash", str(signature), pem_ref):
            raise ScopeValidationError(
                "Authorization manifest signature verification failed"
            )

        require_reg = require_key_registry
        if require_reg is None:
            require_reg = require_signature
        key_status = verify_policy_signing_key_status(
            policy_dir,
            key_id=key_id or pem_ref,
            public_key_path=key_path,
            require_registry=bool(require_reg),
        )

        rebuilt["manifest_signature"] = signature
        rebuilt["manifest_signature_key_id"] = key_id or pem_ref
        rebuilt["verified_manifest_signature"] = True
        rebuilt["verified_policy_signing_key_status"] = key_status.get("status")

    return rebuilt


def write_signed_manifest(
    policy_dir: str | Path,
    out_path: str | Path,
    signer,
    *,
    public_key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Build, sign, and persist an authorization manifest for startup verification."""
    built = build_authorization_manifest(policy_dir)
    signed = sign_manifest(built, signer)
    if public_key_path is not None:
        signed["manifest_signature_public_key_path"] = str(public_key_path)
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(signed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return signed


def production_manifest_required() -> bool:
    """True when production/institutional profiles must authenticate the manifest.

    The unsigned-manifest escape hatch is disabled whenever production mode is
    active (``SCOPE_PRODUCTION_MODE``). Development may still set
    ``SCOPE_ALLOW_UNSIGNED_AUTHORIZATION_MANIFEST`` to skip signature gates.
    """
    from scope.config import is_production_mode

    if is_production_mode():
        return True
    allow_unsigned = os.environ.get(
        "SCOPE_ALLOW_UNSIGNED_AUTHORIZATION_MANIFEST", ""
    ).lower() in ("1", "true", "yes")
    if allow_unsigned:
        return False
    return os.environ.get(
        "SCOPE_REQUIRE_SIGNED_AUTHORIZATION_MANIFEST", ""
    ).lower() in ("1", "true", "yes", "institutional")
