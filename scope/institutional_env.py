"""Institutional wiring surface: env catalog, sibling clone URLs, readiness checks.

Operators configure GitHub org vars/secrets and local env from
``docs/env.institutional.example``. This module is the in-code checklist so
names stay aligned with ``production_rest_ready`` and CI.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from scope.external_contracts import (
    AKTA_REPO_ENV,
    PCS_CORE_REPO_ENV,
    PF_CORE_REPO_ENV,
    institutional_live_contracts_required,
    live_contract_status,
)
from scope.rest_auth import production_rest_ready

# Local / CI checkout paths (tests + scripts/ci.sh)
SIBLING_PATH_ENVS: tuple[str, ...] = (
    PF_CORE_REPO_ENV,
    PCS_CORE_REPO_ENV,
    AKTA_REPO_ENV,
)

# GitHub Actions org/repo *variables* used as git clone URLs.
# Canonical names match the institutional job today; CLONE_URL aliases are
# accepted as clearer synonyms (see resolve_sibling_clone_url).
SIBLING_CLONE_URL_ENVS: dict[str, tuple[str, ...]] = {
    "pf_core": ("PF_CORE_REPO", "PF_CORE_REPO_CLONE_URL"),
    "pcs_core": ("PCS_CORE_REPO", "PCS_CORE_REPO_CLONE_URL"),
    "akta": ("AKTA_REPO", "AKTA_REPO_CLONE_URL"),
}

SIBLING_CLONE_TO_PATH: dict[str, str] = {
    "pf_core": PF_CORE_REPO_ENV,
    "pcs_core": PCS_CORE_REPO_ENV,
    "akta": AKTA_REPO_ENV,
}

# Predictable local layout used by scripts/clone_sibling_contracts.*
DEFAULT_SIBLING_DIR_NAMES: dict[str, str] = {
    "pf_core": "pf-core",
    "pcs_core": "pcs-core",
    "akta": "akta",
}


@dataclass(frozen=True)
class EnvVarSpec:
    name: str
    category: str
    required_for_production: bool
    description: str
    secret: bool = False
    alternatives: tuple[str, ...] = ()


# Full operator-facing catalog (keep in sync with docs/env.institutional.example).
INSTITUTIONAL_ENV_CATALOG: tuple[EnvVarSpec, ...] = (
    EnvVarSpec(
        "SCOPE_PRODUCTION_MODE",
        "mode",
        True,
        "Set true/production to enable fail-closed production gates",
    ),
    EnvVarSpec(
        "SCOPE_OIDC_JWKS_URL",
        "idp",
        True,
        "IdP JWKS URL for RS256 JWT verification (or use SCOPE_OIDC_PUBLIC_KEY_PEM)",
        alternatives=("SCOPE_OIDC_PUBLIC_KEY_PEM",),
    ),
    EnvVarSpec(
        "SCOPE_OIDC_PUBLIC_KEY_PEM",
        "idp",
        True,
        "Static OIDC public key PEM path or inline PEM (alternative to JWKS)",
        alternatives=("SCOPE_OIDC_JWKS_URL",),
    ),
    EnvVarSpec(
        "SCOPE_OIDC_ISSUER",
        "idp",
        False,
        "Expected JWT iss claim",
    ),
    EnvVarSpec(
        "SCOPE_OIDC_AUDIENCE",
        "idp",
        False,
        "Expected JWT aud claim",
    ),
    EnvVarSpec(
        "SCOPE_OIDC_ENABLED",
        "idp",
        False,
        "Enable REST middleware identity binding when set",
    ),
    EnvVarSpec(
        "SCOPE_TENANT_POLICY_MAP",
        "tenant",
        True,
        "JSON map of tenant_id -> policy_dir (or SCOPE_TENANT_AUTH_MAP)",
        alternatives=("SCOPE_TENANT_AUTH_MAP",),
    ),
    EnvVarSpec(
        "SCOPE_TENANT_AUTH_MAP",
        "tenant",
        True,
        "Alias for tenant authorization mapping JSON",
        alternatives=("SCOPE_TENANT_POLICY_MAP",),
    ),
    EnvVarSpec(
        "SCOPE_POLICY_DIR",
        "policy",
        True,
        "Server-controlled policy bundle root (must include IAL/SAL YAML)",
        alternatives=("SCOPE_POLICY_BUNDLE_ROOT",),
    ),
    EnvVarSpec(
        "SCOPE_POLICY_BUNDLE_ROOT",
        "policy",
        True,
        "Alias for SCOPE_POLICY_DIR",
        alternatives=("SCOPE_POLICY_DIR",),
    ),
    EnvVarSpec(
        "SCOPE_ARTIFACT_STORE_ROOT",
        "storage",
        True,
        "Server-controlled artifact store root directory",
    ),
    EnvVarSpec(
        "SCOPE_LEDGER_DATABASE_URL",
        "ledger",
        True,
        "PostgreSQL DSN for transactional ledger",
        secret=True,
        alternatives=("SCOPE_POSTGRES_URL",),
    ),
    EnvVarSpec(
        "SCOPE_POSTGRES_URL",
        "ledger",
        True,
        "Alias for SCOPE_LEDGER_DATABASE_URL",
        secret=True,
        alternatives=("SCOPE_LEDGER_DATABASE_URL",),
    ),
    EnvVarSpec(
        "SCOPE_LEDGER_BACKEND",
        "ledger",
        False,
        "Ledger backend: postgres (institutional default) or sqlite",
    ),
    EnvVarSpec(
        "SCOPE_ALLOW_SQLITE_LEDGER_IN_PRODUCTION",
        "ledger",
        False,
        "Explicit escape hatch; leave unset in real production",
    ),
    EnvVarSpec(
        "SCOPE_ISSUER_SIGNING_KEY",
        "issuer",
        True,
        "Path to Ed25519 issuer private key PEM (signing)",
        secret=True,
        alternatives=("SCOPE_SIGNING_KEY", "SCOPE_ISSUER_PUBLIC_KEY", "SCOPE_ISSUER_VERIFY_KEY"),
    ),
    EnvVarSpec(
        "SCOPE_SIGNING_KEY",
        "issuer",
        True,
        "Alias for issuer/signing private key path",
        secret=True,
        alternatives=("SCOPE_ISSUER_SIGNING_KEY",),
    ),
    EnvVarSpec(
        "SCOPE_ISSUER_PUBLIC_KEY",
        "issuer",
        True,
        "Path to Ed25519 issuer public key PEM (verify)",
        alternatives=("SCOPE_ISSUER_VERIFY_KEY", "SCOPE_ISSUER_SIGNING_KEY"),
    ),
    EnvVarSpec(
        "SCOPE_ISSUER_VERIFY_KEY",
        "issuer",
        True,
        "Alias for SCOPE_ISSUER_PUBLIC_KEY",
        alternatives=("SCOPE_ISSUER_PUBLIC_KEY",),
    ),
    EnvVarSpec(
        "SCOPE_AUTHORIZATION_MANIFEST_PATH",
        "manifest",
        True,
        "Path to signed authorization manifest JSON/YAML",
    ),
    EnvVarSpec(
        "SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY",
        "manifest",
        True,
        "Path to Ed25519 public key that verifies the authorization manifest",
    ),
    EnvVarSpec(
        "SCOPE_ENFORCE_RBAC",
        "rbac",
        False,
        "Require org RBAC on decision submit",
    ),
    EnvVarSpec(
        "SCOPE_LEDGER_DELIVERY_MODE",
        "ledger",
        False,
        "best_effort or fail_closed for remote/WORM sinks",
    ),
    EnvVarSpec(
        "SCOPE_KMS_ENDPOINT",
        "kms",
        False,
        "Institutional KMS endpoint (alternative signing verifier path)",
        secret=True,
    ),
    EnvVarSpec(
        "SCOPE_KMS_KEY_ID",
        "kms",
        False,
        "KMS key id when using SCOPE_KMS_ENDPOINT",
    ),
    EnvVarSpec(
        "PF_CORE_REPO_PATH",
        "siblings",
        False,
        "Local checkout path for PF-Core live contract tests",
    ),
    EnvVarSpec(
        "PCS_CORE_REPO_PATH",
        "siblings",
        False,
        "Local checkout path for PCS live contract tests",
    ),
    EnvVarSpec(
        "AKTA_REPO_PATH",
        "siblings",
        False,
        "Local checkout path for AKTA live contract tests",
    ),
    EnvVarSpec(
        "PF_CORE_REPO",
        "siblings_ci",
        False,
        "GitHub Actions org var: clone URL for PF-Core (alias PF_CORE_REPO_CLONE_URL)",
    ),
    EnvVarSpec(
        "PCS_CORE_REPO",
        "siblings_ci",
        False,
        "GitHub Actions org var: clone URL for PCS (alias PCS_CORE_REPO_CLONE_URL)",
    ),
    EnvVarSpec(
        "AKTA_REPO",
        "siblings_ci",
        False,
        "GitHub Actions org var: clone URL for AKTA (alias AKTA_REPO_CLONE_URL)",
    ),
    EnvVarSpec(
        "PF_CORE_REPO_CLONE_URL",
        "siblings_ci",
        False,
        "Clearer alias for PF_CORE_REPO clone URL org var",
    ),
    EnvVarSpec(
        "PCS_CORE_REPO_CLONE_URL",
        "siblings_ci",
        False,
        "Clearer alias for PCS_CORE_REPO clone URL org var",
    ),
    EnvVarSpec(
        "AKTA_REPO_CLONE_URL",
        "siblings_ci",
        False,
        "Clearer alias for AKTA_REPO clone URL org var",
    ),
    EnvVarSpec(
        "SCOPE_REQUIRE_LIVE_CONTRACTS",
        "ci",
        False,
        "When true/institutional, missing sibling paths fail CI (fail-closed)",
    ),
    EnvVarSpec(
        "SCOPE_REQUIRE_LIVE_POSTGRES",
        "ci",
        False,
        "When true, live Postgres ledger tests are required",
    ),
    EnvVarSpec(
        "SCOPE_CI_PROFILE",
        "ci",
        False,
        "local or institutional (set by scripts/ci.sh --institutional)",
    ),
)


def resolve_sibling_clone_url(sibling: str) -> str | None:
    """Return the first non-empty clone URL env for a sibling key."""
    names = SIBLING_CLONE_URL_ENVS.get(sibling, ())
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return None


def sibling_clone_url_status() -> dict[str, str | None]:
    return {key: resolve_sibling_clone_url(key) for key in SIBLING_CLONE_URL_ENVS}


def missing_sibling_paths() -> list[str]:
    """Path env vars that are unset or do not point at a directory."""
    from pathlib import Path

    missing: list[str] = []
    for name in SIBLING_PATH_ENVS:
        raw = os.environ.get(name, "").strip()
        if not raw or not Path(raw).is_dir():
            missing.append(name)
    return missing


def assert_live_contract_paths_or_raise() -> None:
    """Fail-closed gate used by CI helpers when live contracts are required."""
    if not institutional_live_contracts_required():
        return
    missing = missing_sibling_paths()
    if missing:
        raise RuntimeError(
            "SCOPE_REQUIRE_LIVE_CONTRACTS requires sibling repositories for: "
            + ", ".join(missing)
        )


def catalog_by_name() -> dict[str, EnvVarSpec]:
    return {spec.name: spec for spec in INSTITUTIONAL_ENV_CATALOG}


def production_env_checklist() -> dict[str, Any]:
    """
    Report production wiring status without contacting a live IdP.

    Uses ``production_rest_ready`` for fail-closed gates and annotates which
    catalog entries are present in the process environment.
    """
    ready, missing_reqs = production_rest_ready()
    present = {
        spec.name: bool(os.environ.get(spec.name))
        for spec in INSTITUTIONAL_ENV_CATALOG
        if spec.category not in ("siblings", "siblings_ci", "ci")
    }
    return {
        "production_rest_ready": ready,
        "missing_requirements": missing_reqs,
        "env_present": present,
        "sibling_paths": live_contract_status(),
        "sibling_clone_urls_configured": {
            k: v is not None for k, v in sibling_clone_url_status().items()
        },
    }


def github_org_vars_checklist() -> list[dict[str, str]]:
    """Document GitHub Actions org/repo variables operators must set."""
    return [
        {
            "name": "PF_CORE_REPO",
            "also": "PF_CORE_REPO_CLONE_URL",
            "purpose": "HTTPS/SSH clone URL for PF-Core sibling",
        },
        {
            "name": "PCS_CORE_REPO",
            "also": "PCS_CORE_REPO_CLONE_URL",
            "purpose": "HTTPS/SSH clone URL for PCS sibling",
        },
        {
            "name": "AKTA_REPO",
            "also": "AKTA_REPO_CLONE_URL",
            "purpose": "HTTPS/SSH clone URL for AKTA sibling",
        },
        {
            "name": "PF_CORE_REPO_PATH",
            "also": "",
            "purpose": "Pre-mounted path on self-hosted runners (alternative to clone URL)",
        },
        {
            "name": "PCS_CORE_REPO_PATH",
            "also": "",
            "purpose": "Pre-mounted path on self-hosted runners",
        },
        {
            "name": "AKTA_REPO_PATH",
            "also": "",
            "purpose": "Pre-mounted path on self-hosted runners",
        },
        {
            "name": "SCOPE_REQUIRE_LIVE_CONTRACTS",
            "also": "",
            "purpose": "Set to true to fail CI when any sibling path is missing",
        },
    ]
