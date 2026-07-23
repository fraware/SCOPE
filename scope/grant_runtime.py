"""Authenticated runtime grant checking (P0-G)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from scope.authorization_envelope import (
    RESPONSIBILITY_RANK,
    AuthorizationEnvelope,
    target_is_narrower_or_equal,
)
from scope.errors import GrantValidationError
from scope.expiration import check_expiration
from scope.hash import verify_hash
from scope.signing import Verifier, verify_artifact_signature


@dataclass
class RuntimeActionContext:
    """Full runtime context required to consume a grant."""

    requested_tool: str
    operation: str | None = None
    target: dict[str, Any] = field(default_factory=dict)
    environment: dict[str, Any] = field(default_factory=dict)
    responsibility_level: str | None = None
    item_count: int = 1
    protocol_version: str | None = None
    evidence_state: str | None = None
    validation_status: str | None = None
    model_version: str | None = None
    tool_registry_version: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RuntimeActionContext:
        environment = dict(data.get("environment") or {})
        for key in ("tenant_id", "project_id", "domain_overlay", "deployment_id"):
            if data.get(key) is not None and key not in environment:
                environment[key] = data[key]
        target = dict(data.get("target") or {})
        if data.get("protocol_version") and "protocol_version" not in target:
            # Keep target typed when protocol bindings are present.
            if target and "type" not in target:
                target["type"] = "protocol"
        return cls(
            requested_tool=str(data["requested_tool"]),
            operation=data.get("operation"),
            target=target,
            environment=environment,
            responsibility_level=data.get("responsibility_level"),
            item_count=int(data.get("item_count") or 1),
            protocol_version=data.get("protocol_version"),
            evidence_state=data.get("evidence_state"),
            validation_status=data.get("validation_status"),
            model_version=data.get("model_version"),
            tool_registry_version=data.get("tool_registry_version"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "requested_tool": self.requested_tool,
            "operation": self.operation,
            "target": dict(self.target),
            "environment": dict(self.environment),
            "responsibility_level": self.responsibility_level,
            "item_count": self.item_count,
            "protocol_version": self.protocol_version,
            "evidence_state": self.evidence_state,
            "validation_status": self.validation_status,
            "model_version": self.model_version,
            "tool_registry_version": self.tool_registry_version,
        }


def verify_external_grant_artifact(
    grant: dict[str, Any],
    *,
    issuer_verifier: Verifier | None = None,
    require_issuer_signature: bool = False,
) -> dict[str, Any]:
    """
    Full verification chain for an external grant artifact.

    A caller-supplied fabricated grant dictionary must never authorize an action
    once require_issuer_signature is true (production).
    """
    if "grant_hash" not in grant or not verify_hash(grant, "grant_hash"):
        raise GrantValidationError("Grant hash verification failed")
    if require_issuer_signature or grant.get("grant_signature"):
        if not grant.get("grant_signature"):
            raise GrantValidationError("Grant missing issuer signature")
        if grant.get("signed_payload_hash") != grant.get("grant_hash"):
            raise GrantValidationError("signed_payload_hash must equal grant_hash")
        if issuer_verifier is None:
            raise GrantValidationError("Issuer verifier required for external grant")
        if not verify_artifact_signature(
            grant,
            issuer_verifier,
            hash_field="grant_hash",
            signature_field="grant_signature",
        ):
            raise GrantValidationError("Grant issuer signature verification failed")
    auth = grant.get("authorization") or {}
    if not auth.get("authorization_envelope"):
        raise GrantValidationError("Grant missing authorization.authorization_envelope")
    return grant


def enforce_envelope_against_runtime(
    grant: dict[str, Any],
    context: RuntimeActionContext,
    *,
    ledger_used: bool = False,
    ledger_revoked: bool = False,
    uses_consumed: int = 0,
    expiration_context: dict[str, Any] | None = None,
) -> tuple[bool, str | None, str | None]:
    """Enforce all envelope dimensions against a runtime action context."""
    if ledger_revoked:
        return False, "Grant revoked per ledger", "grant_revoked"

    try:
        check_expiration(
            grant,
            expiration_context if expiration_context is not None else context.to_dict(),
            used=ledger_used,
        )
    except Exception as exc:
        return False, str(exc), "grant_expired"

    auth = grant.get("authorization") or {}
    raw_env = auth.get("authorization_envelope")
    if not raw_env:
        # Legacy path: tool list only (non-production callers)
        tool = context.requested_tool
        if tool in auth.get("blocked_tools", []):
            return False, f"Tool '{tool}' is blocked by grant", "tool_blocked"
        allowed = auth.get("allowed_tools", [])
        if tool not in allowed and "*" not in allowed:
            return False, f"Tool '{tool}' not in allowed tools", "tool_not_allowed"
        return True, None, None

    envelope = AuthorizationEnvelope.from_dict(dict(raw_env))
    tool = context.requested_tool

    if tool in envelope.blocked_tools or tool in auth.get("blocked_tools", []):
        return False, f"Tool '{tool}' is blocked by grant", "tool_blocked"
    allowed = set(envelope.allowed_tools) | set(auth.get("allowed_tools") or [])
    if tool not in allowed and "*" not in allowed:
        return False, f"Tool '{tool}' not in allowed tools", "tool_not_allowed"

    if context.operation:
        from scope.authorization_envelope import FAMILY_OPERATIONS

        ops = FAMILY_OPERATIONS.get(envelope.family, [])
        if context.operation not in ops:
            return False, f"Unknown operation '{context.operation}'", "operation_not_covered"
        if ops.index(context.operation) > ops.index(envelope.operation):
            return False, "Requested operation exceeds grant", "operation_not_covered"

    if envelope.environment:
        for key, value in envelope.environment.items():
            runtime_val = context.environment.get(key)
            if runtime_val is None and hasattr(context, key):
                runtime_val = getattr(context, key)
            if runtime_val != value:
                # Legacy callers often omit environment; only enforce when runtime
                # supplies a conflicting value for a bound key.
                if runtime_val is None:
                    continue
                return (
                    False,
                    f"Runtime environment '{key}' not covered by grant",
                    "environment_not_covered",
                )

    if envelope.target and context.target:
        if not target_is_narrower_or_equal(context.target, envelope.target):
            return False, "Runtime target not covered by grant", "target_not_covered"

    if context.responsibility_level:
        if RESPONSIBILITY_RANK.get(context.responsibility_level, 99) > RESPONSIBILITY_RANK.get(
            envelope.responsibility_ceiling, 0
        ):
            return (
                False,
                "Responsibility level exceeds grant ceiling",
                "responsibility_exceeded",
            )

    card = envelope.cardinality
    mode = card.get("mode", "single")
    max_uses = card.get("maximum_uses")
    if mode == "single" and (ledger_used or uses_consumed >= 1):
        return False, "Single-use grant already consumed", "cardinality_exhausted"
    if max_uses is not None and uses_consumed >= int(max_uses):
        return False, "Grant cardinality exhausted", "cardinality_exhausted"
    max_items = card.get("maximum_items")
    if max_items is not None and context.item_count > int(max_items):
        return False, "item_count exceeds grant maximum_items", "cardinality_exceeded"

    # Constraint checks. Version/evidence bindings are enforced via expiration
    # rules (check_expiration), not as hard exact-match constraints here.
    expiration_managed = {
        "protocol_version",
        "evidence_state",
        "model_version",
        "tool_registry_version",
        "validation_status",
    }
    constraints = {**(grant.get("constraints") or {}), **envelope.constraints}
    for key, expected in constraints.items():
        if key in expiration_managed or key in (
            "single_use",
            "requires_recording",
            "requires_pf_core_trace",
        ):
            continue
        if key in ("project_id", "domain_overlay"):
            runtime_val = context.environment.get(key)
            if runtime_val is not None and expected is not None and runtime_val != expected:
                return (
                    False,
                    f"Constraint '{key}' not satisfied",
                    "constraint_violation",
                )

    return True, None, None
