"""Authenticated runtime grant checking (SCOPE 2.1 / WS7)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Mapping

from scientific_authorization_contracts.runtime_request import (
    request_contained_by_envelope,
)

from scope.authorization_envelope import AuthorizationEnvelope
from scope.errors import GrantValidationError
from scope.expiration import check_expiration
from scope.hash import verify_hash
from scope.signing import Verifier, verify_artifact_signature


@dataclass
class RuntimeActionContext:
    """Full runtime context required to authorize or consume a grant."""

    requested_tool: str
    family: str | None = None
    operation: str | None = None
    target: dict[str, Any] = field(default_factory=dict)
    environment: dict[str, Any] = field(default_factory=dict)
    responsibility_level: str | None = None
    item_count: int = 1
    protocol_version: str | None = None
    evidence_state: str | None = None
    validation_status: str | None = None
    model_version: str | None = None
    tool_registry_hash: str | None = None
    policy_manifest_hash: str | None = None
    domain_overlay_hash: str | None = None
    safety_incident_state: str | None = None
    # Bound evidence for mandatory controls (requires_*). Fail closed if absent.
    control_evidence: dict[str, Any] = field(default_factory=dict)
    # Legacy alias retained for one-release compatibility with older callers.
    tool_registry_version: str | None = None
    # Optional action-type binding checked against grant approved_actions (AS-04).
    scientific_action_type: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RuntimeActionContext:
        environment = dict(data.get("environment") or {})
        for key in (
            "tenant_id",
            "project_id",
            "institution_id",
            "domain_overlay",
            "deployment_id",
            "facility_id",
            "jurisdiction",
            "data_classification",
        ):
            if data.get(key) is not None and key not in environment:
                environment[key] = data[key]
        target = dict(data.get("target") or {})
        # Production must not infer target type from arbitrary fields.
        tool_registry_hash = data.get("tool_registry_hash")
        tool_registry_version = data.get("tool_registry_version")
        if tool_registry_hash is None and tool_registry_version is not None:
            tool_registry_hash = tool_registry_version
        if tool_registry_version is None and tool_registry_hash is not None:
            tool_registry_version = tool_registry_hash
        control_evidence = dict(data.get("control_evidence") or {})
        return cls(
            requested_tool=str(data["requested_tool"]),
            family=data.get("family"),
            operation=data.get("operation"),
            target=target,
            environment=environment,
            responsibility_level=data.get("responsibility_level"),
            item_count=int(data.get("item_count") or 1),
            protocol_version=data.get("protocol_version"),
            evidence_state=data.get("evidence_state"),
            validation_status=data.get("validation_status"),
            model_version=data.get("model_version"),
            tool_registry_hash=tool_registry_hash,
            policy_manifest_hash=data.get("policy_manifest_hash"),
            domain_overlay_hash=data.get("domain_overlay_hash"),
            safety_incident_state=data.get("safety_incident_state"),
            control_evidence=control_evidence,
            tool_registry_version=tool_registry_version,
            scientific_action_type=(
                str(data["scientific_action_type"])
                if data.get("scientific_action_type") is not None
                else None
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        out = {
            "requested_tool": self.requested_tool,
            "family": self.family,
            "operation": self.operation,
            "target": dict(self.target),
            "environment": dict(self.environment),
            "responsibility_level": self.responsibility_level,
            "item_count": self.item_count,
            "protocol_version": self.protocol_version,
            "evidence_state": self.evidence_state,
            "validation_status": self.validation_status,
            "model_version": self.model_version,
            "tool_registry_hash": self.tool_registry_hash,
            "policy_manifest_hash": self.policy_manifest_hash,
            "domain_overlay_hash": self.domain_overlay_hash,
            "safety_incident_state": self.safety_incident_state,
            "control_evidence": dict(self.control_evidence),
            "tool_registry_version": self.tool_registry_version
            or self.tool_registry_hash,
        }
        if self.scientific_action_type is not None:
            out["scientific_action_type"] = self.scientific_action_type
        return out

    def expiration_context(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        """Flatten runtime fields for absolute/event expiration checks."""
        ctx = {**(extra or {}), **self.to_dict()}
        # Flatten environment keys used by legacy expiration triggers.
        for key, value in self.environment.items():
            ctx.setdefault(key, value)
        if self.safety_incident_state:
            ctx.setdefault("safety_incident", True)
            ctx.setdefault("safety_incident_state", self.safety_incident_state)
        if self.tool_registry_hash and "tool_registry_version" not in ctx:
            ctx["tool_registry_version"] = self.tool_registry_hash
        return ctx


@dataclass(frozen=True)
class AuthorizationResult:
    """Canonical result of preflight or authorize-and-consume."""

    allowed: bool
    reason: str | None = None
    code: str | None = None
    grant_id: str | None = None
    consumed: bool = False
    idempotent_replay: bool = False
    uses: int | None = None
    event_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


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
    from scope.grant_profiles import validate_grant_against_profile

    validate_grant_against_profile(dict(grant))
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
    ledger_superseded: bool = False,
    uses_consumed: int = 0,
    expiration_context: dict[str, Any] | None = None,
    require_bound_context: bool = True,
) -> tuple[bool, str | None, str | None]:
    """Enforce all envelope dimensions against a runtime action context."""
    if ledger_revoked:
        return False, "Grant revoked per ledger", "grant_revoked"
    if ledger_superseded:
        return False, "Grant superseded per ledger", "grant_superseded"

    exp_ctx = (
        expiration_context
        if expiration_context is not None
        else context.expiration_context()
    )
    try:
        check_expiration(grant, exp_ctx, used=ledger_used)
    except Exception as exc:
        return False, str(exc), "grant_expired"

    # Bound policy-manifest / tool-registry hashes: a changed runtime value fails closed.
    provenance = grant.get("provenance") or {}
    bound_manifest = (
        provenance.get("authorization_manifest_hash")
        or provenance.get("verified_policy_manifest_hash")
        or grant.get("authorization_manifest_hash")
        or provenance.get("manifest_hash")
    )
    if bound_manifest and context.policy_manifest_hash is not None:
        if context.policy_manifest_hash != bound_manifest:
            return False, "Policy manifest hash changed", "grant_expired"

    grant_constraints = dict(grant.get("constraints") or {})
    bound_registry = grant_constraints.get("tool_registry_version")
    runtime_registry = context.tool_registry_hash or context.tool_registry_version
    if bound_registry and runtime_registry is not None:
        if runtime_registry != bound_registry:
            return False, "Tool registry hash changed", "grant_expired"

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

    # Envelope allowlist is authoritative; do not widen via flattened auth lists.
    allowed = set(envelope.allowed_tools)
    flat_allowed = set(auth.get("allowed_tools") or [])
    if flat_allowed and flat_allowed != allowed and "*" not in allowed:
        if not flat_allowed.issubset(allowed) and "*" not in flat_allowed:
            return False, "Grant auth.allowed_tools diverges from envelope", "tool_not_allowed"
    if tool not in allowed and "*" not in allowed:
        return False, f"Tool '{tool}' not in allowed tools", "tool_not_allowed"

    request = context.to_dict()
    # Flatten environment so typed constraint evaluators can see bound keys.
    for key, value in context.environment.items():
        request.setdefault(key, value)
    approved_actions = auth.get("approved_actions") or []
    runtime_action = request.get("scientific_action_type") or (
        expiration_context or {}
    ).get("scientific_action_type")
    if (
        approved_actions
        and runtime_action is not None
        and str(runtime_action) not in {str(a) for a in approved_actions}
    ):
        return (
            False,
            f"Runtime action '{runtime_action}' not in grant approved_actions",
            "action_mismatch",
        )

    budget = grant_constraints.get("usage_budget")
    if isinstance(budget, Mapping) and budget.get("max_effects") is not None:
        if int(context.item_count) > int(budget["max_effects"]):
            return (
                False,
                "item_count exceeds usage_budget.max_effects",
                "cardinality_exceeded",
            )

    ok, reason = request_contained_by_envelope(
        envelope,
        request,
        uses_consumed=uses_consumed,
        require_bound_context=require_bound_context,
    )
    if not ok:
        code = reason or "not_authorized"
        message = {
            "insufficient_runtime_context": "Runtime context missing bound grant dimension",
            "operation_not_covered": "Requested operation exceeds grant",
            "environment_not_covered": "Runtime environment not covered by grant",
            "target_not_covered": "Runtime target not covered by grant",
            "responsibility_exceeded": "Responsibility level exceeds grant ceiling",
            "cardinality_exhausted": "Grant cardinality exhausted",
            "cardinality_exceeded": "item_count exceeds grant maximum_items",
            "family_not_covered": "Runtime family not covered by grant",
            "tool_blocked": f"Tool '{tool}' is blocked by grant",
            "tool_not_allowed": f"Tool '{tool}' not in allowed tools",
            "action_mismatch": "Runtime action not covered by grant approved_actions",
        }.get(code, reason)
        if code and code.startswith("constraint_not_satisfied:"):
            message = f"Constraint '{code.split(':', 1)[1]}' not satisfied"
            code = "constraint_violation"
        return False, message, code

    # Merge grant-level constraints not already on the envelope / environment.
    # Legacy soft keys: only enforce when the runtime supplies a conflicting value.
    skip_keys = {
        "single_use",
        "requires_recording",
        "requires_pf_core_trace",
        "requires_human_observation",
        "requires_release_manifest",
        "protocol_version",
        "protocol_id",
        "evidence_state",
        "model_version",
        "tool_registry_version",
        "validation_status",
        *envelope.environment.keys(),
        *envelope.constraints.keys(),
    }
    soft_env_keys = {
        "project_id",
        "domain_overlay",
        "tenant_id",
        "deployment_id",
        "protocol_id",
    }
    for key, expected in grant_constraints.items():
        if key in skip_keys:
            continue
        if key in soft_env_keys:
            runtime_val = request.get(key)
            if runtime_val is None:
                continue
            if expected is not None and runtime_val != expected:
                return (
                    False,
                    f"Constraint '{key}' not satisfied",
                    "constraint_violation",
                )
            continue
        from scientific_authorization_contracts.constraints import (
            evaluate_constraint_runtime,
        )

        ok_c, reason_c = evaluate_constraint_runtime({key: expected}, request)
        if not ok_c:
            code = reason_c or "constraint_violation"
            if code.startswith("constraint_not_satisfied:"):
                return (
                    False,
                    f"Constraint '{code.split(':', 1)[1]}' not satisfied",
                    "constraint_violation",
                )
            return False, reason_c, "constraint_violation"

    return True, None, "allowed"
