"""REST authentication principals derived from verified credentials."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from scope.errors import ScopeValidationError
from scope.identity import VerifiedIdentity, verify_token_from_env


@dataclass
class AuthenticatedPrincipal:
    caller_id: str
    tenant_id: str
    roles: list[str] = field(default_factory=list)
    api_permissions: list[str] = field(default_factory=list)
    identity_source: str = "service_identity"
    claims: dict[str, Any] = field(default_factory=dict)


PRODUCTION_REST_REQUIREMENTS = (
    "trusted_idp",
    "tenant_authorization_mapping",
    "persistent_transactional_ledger",
    "server_controlled_policy_registry",
    "server_controlled_artifact_store",
    "production_signing_verifier",
    "minimum_ial_sal_policy",
    "signed_authorization_manifest",
)


def production_rest_ready() -> tuple[bool, list[str]]:
    """Return whether production REST may start, plus missing requirements."""
    missing: list[str] = []
    if not (
        os.environ.get("SCOPE_OIDC_JWKS_URL")
        or os.environ.get("SCOPE_OIDC_PUBLIC_KEY_PEM")
        or os.environ.get("SCOPE_REST_SERVICE_IDENTITY")
    ):
        missing.append("trusted_idp")
    if not (
        os.environ.get("SCOPE_TENANT_POLICY_MAP") or os.environ.get("SCOPE_TENANT_AUTH_MAP")
    ):
        missing.append("tenant_authorization_mapping")
    ledger = os.environ.get("SCOPE_LEDGER_PATH") or os.environ.get("SCOPE_LEDGER_SQLITE_PATH")
    backend = os.environ.get("SCOPE_LEDGER_BACKEND", "")
    if not ledger and backend not in ("sqlite", "sql", "transactional", "postgres", "postgresql"):
        missing.append("persistent_transactional_ledger")
    if not os.environ.get("SCOPE_POLICY_DIR") and not os.environ.get("SCOPE_POLICY_BUNDLE_ROOT"):
        missing.append("server_controlled_policy_registry")
    if not os.environ.get("SCOPE_ARTIFACT_STORE_ROOT"):
        missing.append("server_controlled_artifact_store")
    if not (
        os.environ.get("SCOPE_SIGNING_KEY")
        or os.environ.get("SCOPE_ISSUER_SIGNING_KEY")
        or os.environ.get("SCOPE_KMS_ENDPOINT")
    ):
        missing.append("production_signing_verifier")
    policy_dir = os.environ.get("SCOPE_POLICY_DIR")
    if policy_dir:
        from pathlib import Path

        root = Path(policy_dir)
        if not (root / "minimum_identity_assurance.yaml").exists():
            missing.append("minimum_ial_sal_policy")
        if not (root / "minimum_signing_assurance.yaml").exists():
            missing.append("minimum_ial_sal_policy")
    else:
        missing.append("minimum_ial_sal_policy")
    if not os.environ.get("SCOPE_AUTHORIZATION_MANIFEST_PATH"):
        missing.append("signed_authorization_manifest")
    if not os.environ.get("SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY"):
        missing.append("signed_authorization_manifest")
    # de-dupe
    missing = sorted(set(missing))
    return (len(missing) == 0, missing)


def resolve_principal_from_request(
    *,
    authorization_header: str | None,
    policy_dir: str | None = None,
) -> AuthenticatedPrincipal | None:
    """
    Derive caller_id, tenant_id, roles, and API permissions from verified credentials.

    Does not trust X-Scope-Caller-Id / X-Scope-Tenant-Id headers.
    """
    if not authorization_header:
        return None
    if not authorization_header.startswith("Bearer "):
        raise ScopeValidationError("Authorization must be Bearer token")
    token = authorization_header.removeprefix("Bearer ").strip()

    # Optional legacy global API key — treated as service_identity only when
    # SCOPE_API_KEY matches AND SCOPE_ALLOW_LEGACY_API_KEY=1 (non-production default).
    expected = os.environ.get("SCOPE_API_KEY")
    allow_legacy = os.environ.get("SCOPE_ALLOW_LEGACY_API_KEY", "").lower() in (
        "1",
        "true",
        "yes",
    )
    if expected and token == expected:
        prod = os.environ.get("SCOPE_PRODUCTION_MODE", "").lower()
        if prod in ("1", "true", "yes", "production") and not allow_legacy:
            raise ScopeValidationError(
                "Global API keys are not accepted in production; "
                "use authenticated service or user identities"
            )
        service_id = os.environ.get("SCOPE_REST_SERVICE_IDENTITY", "scope-service")
        tenant = os.environ.get("SCOPE_TENANT_ID", "default")
        return AuthenticatedPrincipal(
            caller_id=service_id,
            tenant_id=tenant,
            roles=["service"],
            api_permissions=["*"],
            identity_source="service_identity",
            claims={"sub": service_id, "tenant_id": tenant},
        )

    identity: VerifiedIdentity = verify_token_from_env(token, policy_dir=policy_dir)
    claims = identity.claims
    tenant = str(
        claims.get("tenant_id")
        or claims.get("tid")
        or ""
    )
    if not tenant:
        from scope.config import is_production_mode

        single = os.environ.get("SCOPE_SINGLE_TENANT_ID") or os.environ.get("SCOPE_TENANT_ID")
        if is_production_mode() and not single:
            raise ScopeValidationError(
                "JWT without tenant claim fails in production unless "
                "SCOPE_SINGLE_TENANT_ID / SCOPE_TENANT_ID is configured"
            )
        tenant = single or "default"
    perms = claims.get("scope_api_permissions") or claims.get("permissions") or []
    if isinstance(perms, str):
        perms = [perms]
    return AuthenticatedPrincipal(
        caller_id=identity.reviewer_id,
        tenant_id=tenant,
        roles=[identity.role],
        api_permissions=[str(p) for p in perms],
        identity_source="oidc_jwt",
        claims=claims,
    )


ENDPOINT_PERMISSIONS = (
    "packets:create",
    "decisions:submit",
    "decisions:sign",
    "sessions:create",
    "sessions:vote",
    "grants:issue",
    "grants:check",
    "grants:revoke",
    "queues:read",
    "queues:write",
    "keys:admin",
    "policies:read",
    "policies:admin",
    "export:write",
    "verify:run",
    "ledger:write",
    "identity:verify",
)


def principal_has_permission(principal: AuthenticatedPrincipal, permission: str) -> bool:
    perms = set(principal.api_permissions or [])
    if "*" in perms or "admin" in perms:
        return True
    return permission in perms


def require_permission(permission: str):
    """FastAPI dependency factory binding endpoint actions to API permissions."""

    def _check(principal: AuthenticatedPrincipal) -> AuthenticatedPrincipal:
        if not principal_has_permission(principal, permission):
            raise ScopeValidationError(f"Permission denied: requires '{permission}'")
        return principal

    return _check


def bind_reviewer_to_principal(
    reviewer: dict[str, Any],
    principal: AuthenticatedPrincipal,
    *,
    allow_service_delegation: bool = False,
) -> dict[str, Any]:
    """
    Bind reviewer identity to the authenticated principal.

    A user must not submit a decision on behalf of another reviewer by changing
    the request reviewer dictionary unless a formal service delegation exists.
    """
    bound = dict(reviewer)
    if principal.identity_source == "service_identity" and allow_service_delegation:
        return bound
    if bound.get("reviewer_id") and str(bound["reviewer_id"]) != principal.caller_id:
        raise ScopeValidationError(
            f"Reviewer '{bound.get('reviewer_id')}' does not match authenticated "
            f"principal '{principal.caller_id}'"
        )
    bound["reviewer_id"] = principal.caller_id
    if principal.roles and not bound.get("role"):
        bound["role"] = principal.roles[0]
    return bound
