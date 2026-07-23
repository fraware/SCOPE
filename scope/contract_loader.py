"""SCOPE bridge to scientific-authorization-contracts (installed package only)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import scientific_authorization_contracts as contracts

ENVELOPE_VERSION = contracts.ENVELOPE_VERSION
ENVELOPE_SCHEMA_NAME = "authorization_envelope.v2.schema.json"
GRANT_V2_SCHEMA_NAME = "scope_grant.v2.schema.json"
GRANT_STATUS_SCHEMA_NAME = "scope_grant_status.v1.schema.json"
GRANT_PROFILE_DEVELOPMENT = contracts.GRANT_PROFILE_DEVELOPMENT
GRANT_PROFILE_INSTITUTIONAL = contracts.GRANT_PROFILE_INSTITUTIONAL


def load_grant_profile_schema(profile: str = "development") -> dict[str, Any]:
    return contracts.load_grant_profile_schema(profile)


def contracts_root() -> Path:
    return contracts.contracts_root()


def capability_families() -> frozenset[str]:
    return contracts.capability_families()


def family_operations() -> dict[str, list[str]]:
    return contracts.family_operations()


def responsibility_rank() -> dict[str, int]:
    return contracts.responsibility_rank()


def expiration_events() -> frozenset[str]:
    return contracts.expiration_events()


def legacy_scope_migration() -> dict[str, tuple[str, str]]:
    return contracts.legacy_scope_migration()


def target_types() -> frozenset[str]:
    return contracts.target_types()


def constraint_types() -> dict[str, dict[str, Any]]:
    return contracts.constraint_types()


def load_contract_schema(name: str) -> dict[str, Any]:
    return contracts.load_schema(name)


def authorization_envelope_schema_hash() -> str:
    return contracts.authorization_envelope_schema_hash()


def contracts_package_content_hash() -> str:
    return contracts.contracts_package_content_hash()


def runtime_evaluator_registry_hash() -> str:
    return contracts.runtime_evaluator_registry_hash()


def authorization_schema_provenance() -> dict[str, str]:
    return contracts.authorization_schema_provenance()


def schema_bytes_hash(path: Path) -> str:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return f"sha256:{digest}"


def load_conformance_cases(kind: str) -> list[dict[str, Any]]:
    return contracts.load_conformance_cases(kind)
