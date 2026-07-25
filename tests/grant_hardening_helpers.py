"""Shared helpers for institutional (SCOPE-AS-04) grant envelopes in tests."""

from __future__ import annotations

from typing import Any

from scope.scopes import envelope_for_scope

DEFAULT_ABS_EXP = "2099-01-01T00:00:00Z"
DEFAULT_TENANT = "lab-a"
DEFAULT_PROJECT = "demo_project"
DEFAULT_INSTITUTION = "demo-institution"


def institutional_envelope_dict(
    policy: Any,
    scope: str = "protocol_draft",
    *,
    tenant_id: str = DEFAULT_TENANT,
    project_id: str = DEFAULT_PROJECT,
    institution_id: str = DEFAULT_INSTITUTION,
    absolute_expiration: str = DEFAULT_ABS_EXP,
    expires_after: list[str] | None = None,
    domain_overlay: str | None = "materials_v0.1",
    **envelope_overrides: Any,
) -> dict[str, Any]:
    """Build an approved envelope that satisfies institutional grant bindings."""
    environment: dict[str, Any] = {
        "tenant_id": tenant_id,
        "project_id": project_id,
        "institution_id": institution_id,
    }
    if domain_overlay is not None:
        environment["domain_overlay"] = domain_overlay
    expiration = {
        "absolute_expiration": absolute_expiration,
        "expires_after": list(
            expires_after
            if expires_after is not None
            else ["policy_version_change", "protocol_version_change"]
        ),
    }
    env = envelope_for_scope(
        scope,
        policy,
        environment=environment,
        expiration=expiration,
    ).to_dict()
    # Institutional defaults: bounded single-use unless caller overrides.
    card = dict(env.get("cardinality") or {})
    if card.get("mode") in (None, "unbounded") and "cardinality" not in envelope_overrides:
        env["cardinality"] = {"mode": "single", "maximum_uses": 1, "maximum_items": 1}
    for key, value in envelope_overrides.items():
        if isinstance(value, dict) and isinstance(env.get(key), dict):
            merged = dict(env[key])
            merged.update(value)
            env[key] = merged
        else:
            env[key] = value
    return env


def institutional_approval(
    engine: Any,
    scope: str = "protocol_draft",
    **kwargs: Any,
) -> dict[str, Any]:
    return {
        "type": "approve_narrower_scope",
        "approved_scope": scope,
        "approved_authorization_envelope": institutional_envelope_dict(
            engine.policy, scope, **kwargs
        ),
        "rationale": "as04-institutional",
    }
