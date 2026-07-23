"""Helpers for signed authorization manifest tests (P1-A)."""

from __future__ import annotations

from pathlib import Path

import yaml

from scope.manifest_startup import write_signed_manifest
from scope.signing import Ed25519Signer


def install_signed_manifest(
    policy_dir: Path,
    tmp_path: Path,
    *,
    key_status: str = "active",
) -> tuple[Path, Path, Path, dict]:
    """
    Create a signed manifest + policy_signing_key_registry entry under policy_dir.

    Returns (manifest_path, private_key, public_key, signed_manifest).
    """
    tmp_path.mkdir(parents=True, exist_ok=True)
    key = tmp_path / "policy_signer.pem"
    pub = tmp_path / "policy_signer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    signer = Ed25519Signer(key)
    # Registry must exist before the manifest is built/hashed/signed.
    registry = {
        "version": "policy-signing-key-registry-v1",
        "keys": {
            signer.public_key_ref(): {
                "public_key_ref": signer.public_key_ref(),
                "public_key_file": str(pub),
                "status": key_status,
                "purpose": "authorization_manifest",
            }
        },
    }
    (policy_dir / "policy_signing_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    out = tmp_path / "authorization_manifest.json"
    signed = write_signed_manifest(policy_dir, out, signer, public_key_path=pub)
    return out, key, pub, signed
