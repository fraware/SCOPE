"""Approval scopes and AuthorizationEnvelope bridge (SCOPE 2.0).

The total-order hierarchy is retired for authorization comparisons.
Legacy scope names remain as capability aliases mapped into envelopes.
"""

from __future__ import annotations

from typing import Any

from scope.authorization_envelope import (
    AuthorizationEnvelope,
    envelope_contains,
    envelope_difference,
    envelope_from_legacy_scope,
    envelope_intersection,
    envelope_is_narrower,
    intersect_approving_envelopes,
    legacy_scope_for_envelope,
)
from scope.errors import ScopeValidationError
from scope.policy import PolicyStore

# Re-export envelope operations as the canonical comparison API.
__all__ = [
    "AuthorizationEnvelope",
    "allowed_tools_for_scope",
    "blocked_tools_for_scope",
    "envelope_contains",
    "envelope_difference",
    "envelope_from_legacy_scope",
    "envelope_intersection",
    "envelope_is_narrower",
    "intersect_approving_envelopes",
    "is_stronger",
    "is_weaker_or_equal",
    "legacy_scope_for_envelope",
    "resolve_requested_scope_from_tool",
    "scope_rank",
    "validate_approval_not_overbroad",
    "validate_scope",
]


def validate_scope(scope: str, policy: PolicyStore) -> None:
    known = set(policy.scope_hierarchy)
    if scope not in known:
        raise ScopeValidationError(f"Unknown approval scope: {scope}")


def envelope_for_scope(
    scope: str,
    policy: PolicyStore,
    *,
    target: dict[str, Any] | None = None,
    environment: dict[str, Any] | None = None,
    expiration: dict[str, Any] | None = None,
) -> AuthorizationEnvelope:
    """Build an AuthorizationEnvelope from a legacy scope name + policy tools."""
    validate_scope(scope, policy)
    tools = policy.get_scope_tools(scope)
    return envelope_from_legacy_scope(
        scope,
        allowed_tools=list(tools.get("allowed_tools") or []),
        blocked_tools=list(tools.get("blocked_tools") or []),
        target=target,
        environment=environment,
        expiration=expiration,
    )


def scope_rank(scope: str, policy: PolicyStore) -> int:
    """
    Deprecated compatibility helper.

    Prefer envelope_contains / envelope_is_narrower. Cross-family comparisons
    via this function are unsafe and retained only for transitional callers.
    """
    hierarchy = policy.scope_hierarchy
    if scope not in hierarchy:
        raise ScopeValidationError(f"Unknown approval scope: {scope}")
    return hierarchy.index(scope)


def is_weaker_or_equal(scope_a: str, scope_b: str, policy: PolicyStore) -> bool:
    """True if capability(a) is narrower than or equal to capability(b) within one family."""
    try:
        env_a = envelope_for_scope(scope_a, policy)
        env_b = envelope_for_scope(scope_b, policy)
    except ScopeValidationError:
        return False
    if env_a.family != env_b.family:
        return False
    from scope.authorization_envelope import FAMILY_OPERATIONS

    ops = FAMILY_OPERATIONS[env_a.family]
    return ops.index(env_a.operation) <= ops.index(env_b.operation)


def is_stronger(scope_a: str, scope_b: str, policy: PolicyStore) -> bool:
    """True if capability(a) is strictly stronger than capability(b) within one family."""
    try:
        env_a = envelope_for_scope(scope_a, policy)
        env_b = envelope_for_scope(scope_b, policy)
    except ScopeValidationError:
        return False
    if env_a.family != env_b.family:
        return False
    from scope.authorization_envelope import FAMILY_OPERATIONS

    ops = FAMILY_OPERATIONS[env_a.family]
    return ops.index(env_a.operation) > ops.index(env_b.operation)


def validate_approval_not_overbroad(
    approved_scope: str,
    requested_scope: str | None,
    packet_requested_tool: str | None,
    policy: PolicyStore,
) -> None:
    validate_scope(approved_scope, policy)
    if requested_scope:
        validate_scope(requested_scope, policy)
        approved_env = envelope_for_scope(approved_scope, policy)
        requested_env = envelope_for_scope(requested_scope, policy)
        if approved_env.family != requested_env.family:
            raise ScopeValidationError(
                f"Approved scope '{approved_scope}' is cross-family vs requested "
                f"'{requested_scope}' (incomparable)"
            )
        if not envelope_contains(requested_env, approved_env):
            # Allow equal or narrower approval; reject over-broad
            if not envelope_is_narrower(approved_env, requested_env) and (
                approved_env.operation != requested_env.operation
                or set(approved_env.allowed_tools) - set(requested_env.allowed_tools)
            ):
                # Legacy bridge: if approved is stronger within family operations
                from scope.authorization_envelope import FAMILY_OPERATIONS

                ops = FAMILY_OPERATIONS[approved_env.family]
                if ops.index(approved_env.operation) > ops.index(requested_env.operation):
                    raise ScopeValidationError(
                        f"Approved scope '{approved_scope}' is stronger than "
                        f"requested '{requested_scope}'"
                    )


def resolve_requested_scope_from_tool(tool: str, policy: PolicyStore) -> str | None:
    """Infer a scope that would permit a tool (narrowest matching capability)."""
    matches: list[tuple[AuthorizationEnvelope, str]] = []
    for scope_name in policy.scope_hierarchy:
        scope_def = policy.scope_tools.get(scope_name) or {}
        allowed = scope_def.get("allowed_tools", [])
        if tool in allowed or "*" in allowed:
            env = envelope_for_scope(scope_name, policy)
            matches.append((env, scope_name))
    if not matches:
        return None
    # Prefer narrowest by operation rank within family clusters; fall back to first
    matches.sort(
        key=lambda item: (
            item[0].family,
            item[0].operation,
            len(item[0].allowed_tools),
        )
    )
    return matches[0][1]


def allowed_tools_for_scope(scope: str, policy: PolicyStore) -> list[str]:
    return list(policy.get_scope_tools(scope).get("allowed_tools", []))


def blocked_tools_for_scope(scope: str, policy: PolicyStore) -> list[str]:
    return list(policy.get_scope_tools(scope).get("blocked_tools", []))
