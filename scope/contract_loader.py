"""SCOPE bridge to scientific-authorization-contracts."""

from __future__ import annotations

import hashlib
import json
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CONTRACTS_ROOT = _REPO_ROOT / "scientific-authorization-contracts"
_CONTRACTS_PYTHON = _CONTRACTS_ROOT / "python"

ENVELOPE_VERSION = "scientific-authorization-envelope-v2"
ENVELOPE_SCHEMA_NAME = "authorization_envelope.v2.schema.json"
GRANT_V2_SCHEMA_NAME = "scope_grant.v2.schema.json"
GRANT_STATUS_SCHEMA_NAME = "scope_grant_status.v1.schema.json"


def contracts_root() -> Path:
    return _CONTRACTS_ROOT


def _ensure_contracts_import_path() -> None:
    path = str(_CONTRACTS_PYTHON)
    if path not in sys.path:
        sys.path.insert(0, path)


@lru_cache(maxsize=1)
def _contracts():
    _ensure_contracts_import_path()
    import scientific_authorization_contracts as contracts  # type: ignore[import-not-found]

    return contracts


def capability_families() -> frozenset[str]:
    return _contracts().capability_families()


def family_operations() -> dict[str, list[str]]:
    return _contracts().family_operations()


def responsibility_rank() -> dict[str, int]:
    return _contracts().responsibility_rank()


def expiration_events() -> frozenset[str]:
    return _contracts().expiration_events()


def legacy_scope_migration() -> dict[str, tuple[str, str]]:
    return _contracts().legacy_scope_migration()


def target_types() -> frozenset[str]:
    return _contracts().target_types()


def constraint_types() -> dict[str, dict[str, Any]]:
    return _contracts().constraint_types()


def load_contract_schema(name: str) -> dict[str, Any]:
    return _contracts().load_schema(name)


def authorization_envelope_schema_hash() -> str:
    return _contracts().authorization_envelope_schema_hash()


def authorization_schema_provenance() -> dict[str, str]:
    return _contracts().authorization_schema_provenance()


def schema_bytes_hash(path: Path) -> str:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return f"sha256:{digest}"


def load_conformance_cases(kind: str) -> list[dict[str, Any]]:
    root = _CONTRACTS_ROOT / "conformance" / kind
    if not root.is_dir():
        return []
    cases: list[dict[str, Any]] = []
    for path in sorted(root.glob("*.json")):
        with path.open(encoding="utf-8") as fh:
            cases.append(json.load(fh))
    return cases
