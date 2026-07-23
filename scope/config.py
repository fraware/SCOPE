"""SCOPE runtime configuration."""

from __future__ import annotations

import os


def is_production_mode() -> bool:
    """Return True when unsigned artifacts must be rejected."""
    value = os.environ.get("SCOPE_PRODUCTION_MODE", "").lower()
    return value in ("1", "true", "yes", "production")


def require_signatures() -> bool:
    return is_production_mode()


def allow_dev_ial0() -> bool:
    """Explicit dev override for caller-supplied identity in production mode."""
    value = os.environ.get("SCOPE_ALLOW_DEV_IAL0", "").lower()
    return value in ("1", "true", "yes")


def review_route_promotion_enabled() -> bool:
    """When true, promote valid review_route values to requested_scope."""
    value = os.environ.get("SCOPE_REVIEW_ROUTE_PROMOTION", "true").lower()
    return value not in ("0", "false", "no")


def api_key() -> str | None:
    """Optional bearer token for REST API authentication."""
    return os.environ.get("SCOPE_API_KEY")


def ledger_database_url() -> str | None:
    """PostgreSQL DSN for institutional ledger (primary or alias env)."""
    return os.environ.get("SCOPE_LEDGER_DATABASE_URL") or os.environ.get("SCOPE_POSTGRES_URL")


def allow_sqlite_ledger_in_production() -> bool:
    """Explicit escape hatch; production prefers Postgres by default."""
    value = os.environ.get("SCOPE_ALLOW_SQLITE_LEDGER_IN_PRODUCTION", "").lower()
    return value in ("1", "true", "yes")


def live_postgres_required() -> bool:
    """Institutional CI profile requires a reachable Postgres ledger."""
    value = os.environ.get("SCOPE_REQUIRE_LIVE_POSTGRES", "").lower()
    if value in ("1", "true", "yes", "institutional"):
        return True
    profile = os.environ.get("SCOPE_CI_PROFILE", "").lower()
    return profile in ("institutional", "live")


def resolve_issuer_verifier_from_env():
    """Load issuer Verifier from public or private key env paths."""
    from scope.signing import Ed25519PublicVerifier, Ed25519Signer

    pub = os.environ.get("SCOPE_ISSUER_PUBLIC_KEY") or os.environ.get(
        "SCOPE_ISSUER_VERIFY_KEY"
    )
    if pub:
        return Ed25519PublicVerifier(pub)
    priv = os.environ.get("SCOPE_ISSUER_SIGNING_KEY") or os.environ.get("SCOPE_SIGNING_KEY")
    if priv:
        return Ed25519Signer(priv)
    return None


def resolve_manifest_verifier_from_env():
    """Load authorization-manifest Verifier from env public key path."""
    from scope.signing import Ed25519PublicVerifier

    pub = os.environ.get("SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY")
    if pub:
        return Ed25519PublicVerifier(pub)
    return None
