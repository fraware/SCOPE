"""Canonical SHA256 hashing for SCOPE artifacts (thin wrapper over shared package)."""

from __future__ import annotations

import hashlib
from typing import Any

from scientific_authorization_contracts.hashing import (
    HASH_FIELDS,
    NON_HASHED_FIELDS,
    SIGNATURE_FIELDS,
    attach_hash,
    canonical_json,
    compute_hash,
    strip_hash_fields,
    verify_hash,
)

__all__ = [
    "HASH_FIELDS",
    "NON_HASHED_FIELDS",
    "SIGNATURE_FIELDS",
    "attach_hash",
    "canonical_json",
    "combine_sha256_hashes",
    "compute_hash",
    "scope_trust_root_hash",
    "strip_hash_fields",
    "verify_hash",
]


def combine_sha256_hashes(*hashes: str) -> str:
    """Combine one or more sha256-prefixed digests into a single trust-root hash."""
    parts: list[str] = []
    for value in hashes:
        if not value.startswith("sha256:"):
            raise ValueError(f"Expected sha256-prefixed hash, got: {value!r}")
        parts.append(value)
    digest = hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def scope_trust_root_hash(policy_hash: str, registry_hash: str) -> str:
    """Legacy combiner of policy + registry hashes (superseded by trust manifest digest)."""
    return combine_sha256_hashes(policy_hash, registry_hash)


# Silence unused-import lint if re-exports are only referenced via __all__.
_ = Any
