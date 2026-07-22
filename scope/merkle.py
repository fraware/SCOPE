"""Merkle inclusion proof verification for remote ledger acknowledgments."""

from __future__ import annotations

import hashlib
from typing import Any


def _normalize_digest(value: str) -> str:
    text = str(value).strip()
    if text.startswith("sha256:"):
        return text
    if len(text) == 64 and all(c in "0123456789abcdef" for c in text.lower()):
        return f"sha256:{text.lower()}"
    return text


def _leaf_bytes(digest: str) -> bytes:
    normalized = _normalize_digest(digest)
    hex_part = normalized.removeprefix("sha256:")
    try:
        return bytes.fromhex(hex_part)
    except ValueError:
        return hashlib.sha256(normalized.encode("utf-8")).digest()


def _combine(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(left + right).digest()


def compute_merkle_root(leaf_digests: list[str]) -> str:
    """Compute a binary Merkle root over ordered leaf digests (sha256:...)."""
    if not leaf_digests:
        raise ValueError("Cannot compute Merkle root over empty leaf set")
    level = [_leaf_bytes(d) for d in leaf_digests]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(_combine(left, right))
        level = nxt
    return f"sha256:{level[0].hex()}"


def build_inclusion_proof(leaf_digests: list[str], leaf_index: int) -> list[dict[str, str]]:
    """
    Build a Merkle inclusion proof for ``leaf_index``.

    Each step is ``{"side": "left"|"right", "digest": "sha256:..."}`` where
    ``side`` is the sibling's position relative to the climbing node.
    """
    if leaf_index < 0 or leaf_index >= len(leaf_digests):
        raise IndexError("leaf_index out of range")
    level = [_leaf_bytes(d) for d in leaf_digests]
    index = leaf_index
    proof: list[dict[str, str]] = []
    while len(level) > 1:
        if index % 2 == 0:
            sibling_index = index + 1 if index + 1 < len(level) else index
            side = "right"
        else:
            sibling_index = index - 1
            side = "left"
        sibling = level[sibling_index]
        proof.append({"side": side, "digest": f"sha256:{sibling.hex()}"})
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(_combine(left, right))
        index //= 2
        level = nxt
    return proof


def verify_merkle_inclusion(
    *,
    leaf_digest: str,
    merkle_root: str,
    proof: list[dict[str, Any]] | None,
) -> bool:
    """
    Verify a Merkle inclusion proof.

    Returns True only when recomputed root equals ``merkle_root``.
    Empty/missing proof is accepted solely when leaf equals root (single-leaf tree).
    """
    leaf = _leaf_bytes(leaf_digest)
    expected = _normalize_digest(merkle_root)
    if not proof:
        return f"sha256:{leaf.hex()}" == expected

    current = leaf
    for step in proof:
        side = str(step.get("side") or "").lower()
        sibling = _leaf_bytes(str(step.get("digest") or ""))
        if side == "left":
            current = _combine(sibling, current)
        elif side == "right":
            current = _combine(current, sibling)
        else:
            return False
    return f"sha256:{current.hex()}" == expected
