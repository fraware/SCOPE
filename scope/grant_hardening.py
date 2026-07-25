"""Institutional grant binding and hardening (SCOPE-AS-04).

Production / institutional grants bind action chain, frozen-packet artifact
digests, environment, validity, usage budget, and revocation provenance.
Fail closed: missing bindings raise ``GrantValidationError``.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Mapping

import yaml
from scientific_authorization_contracts.expiration import parse_iso_utc

from scope.authorization_envelope import AuthorizationEnvelope, envelope_contains
from scope.errors import GrantValidationError, PacketValidationError
from scope.packet_finalizer import thaw_packet, verify_artifact_digests

_SHA256_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_MONETARY_BUDGET_KEYS = frozenset(
    {
        "amount",
        "currency",
        "max_amount",
        "monetary_budget",
        "usd",
        "cost",
        "budget_usd",
    }
)

DEFAULT_REVOCATION_POLICY_ID = "scope-ledger-revoke-v1"
DEFAULT_LEDGER_REVOKE_PATH = "grant_revoked"

REQUIRED_ENVIRONMENT_KEYS = ("tenant_id", "project_id", "institution_id")

__all__ = [
    "DEFAULT_LEDGER_REVOKE_PATH",
    "DEFAULT_REVOCATION_POLICY_ID",
    "REQUIRED_ENVIRONMENT_KEYS",
    "assert_no_scope_expansion",
    "bind_artifact_digests_from_packet",
    "load_revocation_policy",
    "normalize_usage_budget",
    "require_absolute_expiration",
    "require_institutional_environment",
    "revocation_provenance_fields",
    "validate_institutional_grant_bindings",
    "validate_usage_budget",
]


def bind_artifact_digests_from_packet(packet: Mapping[str, Any]) -> dict[str, str]:
    """
    Copy the frozen packet's ``artifact_digests`` after integrity verification.

    Fail closed when digests are missing or do not match packet bytes.
    """
    try:
        verify_artifact_digests(packet)
    except PacketValidationError as exc:
        raise GrantValidationError(
            f"grant source cannot bind artifact digests: {exc}"
        ) from exc
    body = thaw_packet(packet)
    digests = body.get("artifact_digests")
    if not isinstance(digests, Mapping) or not digests:
        raise GrantValidationError(
            "insufficient_review_context: frozen packet missing artifact_digests"
        )
    out: dict[str, str] = {}
    for key, value in digests.items():
        if not isinstance(key, str) or not key.strip():
            raise GrantValidationError(
                "insufficient_review_context: artifact_digests keys must be non-empty strings"
            )
        if not isinstance(value, str) or not _SHA256_RE.match(value):
            raise GrantValidationError(
                f"insufficient_review_context: artifact_digests.{key} must be sha256: digest"
            )
        out[key] = value
    return out


def assert_no_scope_expansion(
    *,
    approved_envelope: Mapping[str, Any] | AuthorizationEnvelope,
    issued_envelope: Mapping[str, Any] | AuthorizationEnvelope,
    issued_allowed_tools: list[str] | tuple[str, ...] | None = None,
) -> None:
    """
    Reject finalize-time scope expansion.

    The issued envelope (and flattened allowlist) must be narrower than or equal
    to the reviewer-approved envelope. Tools may only shrink (e.g. AKTA blocks).
    """
    approved = (
        approved_envelope
        if isinstance(approved_envelope, AuthorizationEnvelope)
        else AuthorizationEnvelope.from_dict(dict(approved_envelope))
    )
    issued = (
        issued_envelope
        if isinstance(issued_envelope, AuthorizationEnvelope)
        else AuthorizationEnvelope.from_dict(dict(issued_envelope))
    )
    # approved contains issued ⇒ issued is equal or narrower (no expansion).
    if not envelope_contains(approved, issued):
        raise GrantValidationError(
            "scope_expansion: issued authorization_envelope is wider than "
            "approved_authorization_envelope"
        )
    issued_tools = set(issued.allowed_tools)
    if issued_allowed_tools is not None:
        flat = set(issued_allowed_tools)
        if flat - issued_tools and "*" not in issued_tools:
            raise GrantValidationError(
                "scope_expansion: authorization.allowed_tools wider than envelope"
            )
        issued_tools = flat if flat else issued_tools
    approved_tools = set(approved.allowed_tools)
    if (
        "*" not in approved_tools
        and "*" not in issued_tools
        and issued_tools - approved_tools
    ):
        raise GrantValidationError(
            "scope_expansion: issued allowed_tools not subset of approved envelope"
        )


def require_absolute_expiration(expiration: Mapping[str, Any] | None, *, context: str) -> str:
    """Require a parseable absolute_expiration (institutional / production)."""
    raw = (expiration or {}).get("absolute_expiration")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        raise GrantValidationError(
            f"{context}: absolute_expiration required (ISO-8601 UTC); "
            "expires_after triggers alone are insufficient"
        )
    try:
        parse_iso_utc(str(raw))
    except Exception as exc:
        raise GrantValidationError(
            f"{context}: invalid absolute_expiration timestamp: {raw!r}"
        ) from exc
    return str(raw)


def require_institutional_environment(environment: Mapping[str, Any] | None, *, context: str) -> dict[str, str]:
    """Require non-empty tenant_id, project_id, and institution_id."""
    env = dict(environment or {})
    missing = [
        key
        for key in REQUIRED_ENVIRONMENT_KEYS
        if not isinstance(env.get(key), str) or not str(env.get(key)).strip()
    ]
    if missing:
        raise GrantValidationError(
            f"{context}: environment requires non-empty "
            + ", ".join(missing)
        )
    return {key: str(env[key]).strip() for key in REQUIRED_ENVIRONMENT_KEYS}


def validate_usage_budget(budget: Any) -> dict[str, Any]:
    """
    Validate optional ``usage_budget``.

    ``max_uses`` is required when the object is present. ``max_effects`` is
    optional. Monetary budget fields are rejected (fail closed).
    """
    if budget is None:
        raise GrantValidationError("usage_budget must be an object when present")
    if not isinstance(budget, Mapping):
        raise GrantValidationError("usage_budget must be an object")
    data = dict(budget)
    monetary = sorted(set(data) & _MONETARY_BUDGET_KEYS)
    if monetary:
        raise GrantValidationError(
            "usage_budget must not include monetary fields: " + ", ".join(monetary)
        )
    max_uses = data.get("max_uses")
    if max_uses is None and data.get("maximum_uses") is not None:
        max_uses = data.get("maximum_uses")
    if max_uses is None:
        raise GrantValidationError("usage_budget.max_uses required when usage_budget is set")
    try:
        max_uses_int = int(max_uses)
    except (TypeError, ValueError) as exc:
        raise GrantValidationError("usage_budget.max_uses must be a positive integer") from exc
    if max_uses_int < 1:
        raise GrantValidationError("usage_budget.max_uses must be >= 1")
    out: dict[str, Any] = {"max_uses": max_uses_int}
    if data.get("max_effects") is not None:
        try:
            max_effects = int(data["max_effects"])
        except (TypeError, ValueError) as exc:
            raise GrantValidationError(
                "usage_budget.max_effects must be a positive integer"
            ) from exc
        if max_effects < 1:
            raise GrantValidationError("usage_budget.max_effects must be >= 1")
        out["max_effects"] = max_effects
    return out


def normalize_usage_budget(
    *,
    explicit: Mapping[str, Any] | None,
    cardinality: Mapping[str, Any] | None,
    single_use: bool,
) -> dict[str, Any] | None:
    """Return validated usage_budget when explicit, else None (cardinality remains primary)."""
    if explicit is not None:
        return validate_usage_budget(explicit)
    return None


def load_revocation_policy(policy_dir: str | Path | None) -> dict[str, str]:
    """Load revocation policy ids; fail closed when the file is present but invalid."""
    if policy_dir is None:
        return {
            "revocation_policy_id": DEFAULT_REVOCATION_POLICY_ID,
            "ledger_revoke_path": DEFAULT_LEDGER_REVOKE_PATH,
        }
    path = Path(policy_dir) / "revocation_policy.yaml"
    if not path.is_file():
        return {
            "revocation_policy_id": DEFAULT_REVOCATION_POLICY_ID,
            "ledger_revoke_path": DEFAULT_LEDGER_REVOKE_PATH,
        }
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise GrantValidationError("revocation_policy.yaml must be a mapping")
    policy_id = data.get("revocation_policy_id")
    revoke_path = data.get("ledger_revoke_path")
    if not isinstance(policy_id, str) or not policy_id.strip():
        raise GrantValidationError(
            "revocation_policy.yaml requires non-empty revocation_policy_id"
        )
    if not isinstance(revoke_path, str) or not revoke_path.strip():
        raise GrantValidationError(
            "revocation_policy.yaml requires non-empty ledger_revoke_path"
        )
    return {
        "revocation_policy_id": policy_id.strip(),
        "ledger_revoke_path": revoke_path.strip(),
    }


def revocation_provenance_fields(policy_dir: str | Path | None) -> dict[str, str]:
    return load_revocation_policy(policy_dir)


def validate_institutional_grant_bindings(grant: Mapping[str, Any]) -> None:
    """
    Institutional profile semantic bindings (fail closed).

    Called after JSON Schema validation for the institutional profile.
    """
    source = grant.get("source") or {}
    if not isinstance(source, Mapping):
        raise GrantValidationError("institutional grant requires source object")
    chain = source.get("action_chain_id")
    from scope.packet_finalizer import is_uuid4

    if not is_uuid4(chain):
        raise GrantValidationError(
            "institutional grant source.action_chain_id required (UUID4)"
        )
    digests = source.get("artifact_digests")
    if not isinstance(digests, Mapping) or not digests:
        raise GrantValidationError(
            "institutional grant source.artifact_digests required (from frozen packet)"
        )
    for key, value in digests.items():
        if not isinstance(value, str) or not _SHA256_RE.match(value):
            raise GrantValidationError(
                f"institutional grant source.artifact_digests.{key} must be sha256: digest"
            )

    auth = grant.get("authorization") or {}
    envelope_raw = auth.get("authorization_envelope") or {}
    if not isinstance(envelope_raw, Mapping):
        raise GrantValidationError(
            "institutional grant requires authorization.authorization_envelope"
        )
    require_institutional_environment(
        envelope_raw.get("environment"),
        context="institutional grant",
    )
    require_absolute_expiration(
        grant.get("expiration") or envelope_raw.get("expiration"),
        context="institutional grant",
    )

    provenance = grant.get("provenance") or {}
    if not isinstance(provenance.get("revocation_policy_id"), str) or not str(
        provenance.get("revocation_policy_id")
    ).strip():
        raise GrantValidationError(
            "institutional grant provenance.revocation_policy_id required"
        )
    if not isinstance(provenance.get("ledger_revoke_path"), str) or not str(
        provenance.get("ledger_revoke_path")
    ).strip():
        raise GrantValidationError(
            "institutional grant provenance.ledger_revoke_path required"
        )

    constraints = grant.get("constraints") or {}
    if "usage_budget" in constraints and constraints.get("usage_budget") is not None:
        validate_usage_budget(constraints.get("usage_budget"))
