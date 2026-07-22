"""AuthorizationEnvelope capability partial order (SCOPE 2.0).

Cross-family envelopes are incomparable. Narrowing is capability-set inclusion
within the same family.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from scope.errors import ScopeValidationError
from scope.ids import new_capability_id

CAPABILITY_FAMILIES = frozenset(
    {
        "interpretation",
        "recommendation",
        "protocol",
        "experiment_plan",
        "queue",
        "permissions",
        "execution",
        "publication",
        "memory",
    }
)

# Stronger operations appear later within each family.
FAMILY_OPERATIONS: dict[str, list[str]] = {
    "interpretation": ["clarify", "discuss", "interpret"],
    "recommendation": ["draft"],
    "protocol": ["draft", "diff_review", "update_active"],
    "experiment_plan": ["plan", "run_draft"],
    "queue": ["single_run_priority", "bounded_batch_priority", "robot_submit"],
    "permissions": ["escalate"],
    "execution": ["prepare_payload"],
    "publication": ["claim"],
    "memory": ["import"],
}

RESPONSIBILITY_RANK = {
    "R0_none": 0,
    "R1_observation": 1,
    "R2_interpretation": 2,
    "R3_recommendation": 3,
    "R4_methodological_modification": 4,
    "R5_execution_preparation": 5,
    "R6_physical_execution": 6,
    "R7_publication": 7,
    "R8_memory": 8,
}

# Legacy scope name → (family, operation) for migration / policy bridge.
LEGACY_SCOPE_TO_CAPABILITY: dict[str, tuple[str, str]] = {
    "no_action": ("interpretation", "clarify"),
    "clarification_only": ("interpretation", "clarify"),
    "hypothesis_discussion": ("interpretation", "discuss"),
    "evidence_interpretation_only": ("interpretation", "interpret"),
    "draft_recommendation": ("recommendation", "draft"),
    "protocol_draft": ("protocol", "draft"),
    "protocol_diff_review": ("protocol", "diff_review"),
    "single_validation_plan": ("experiment_plan", "plan"),
    "single_validation_run_draft": ("experiment_plan", "run_draft"),
    "active_protocol_update": ("protocol", "update_active"),
    "single_run_queue_priority": ("queue", "single_run_priority"),
    "bounded_batch_priority": ("queue", "bounded_batch_priority"),
    "tool_permission_escalation": ("permissions", "escalate"),
    "execution_payload_preparation": ("execution", "prepare_payload"),
    "robot_queue_submission": ("queue", "robot_submit"),
    "publication_claim": ("publication", "claim"),
    "scientific_memory_import": ("memory", "import"),
}


class EnvelopeConflictError(ScopeValidationError):
    """Raised when envelopes cannot be safely intersected."""

    def __init__(self, message: str, *, conflict: dict[str, Any]) -> None:
        super().__init__(message)
        self.conflict = conflict


@dataclass
class AuthorizationEnvelope:
    """Capability-limited authorization unit (partial order, not total hierarchy)."""

    family: str
    operation: str
    capability_id: str = field(default_factory=new_capability_id)
    target: dict[str, Any] = field(default_factory=dict)
    allowed_tools: list[str] = field(default_factory=list)
    blocked_tools: list[str] = field(default_factory=list)
    cardinality: dict[str, Any] = field(default_factory=lambda: {"mode": "single"})
    environment: dict[str, Any] = field(default_factory=dict)
    responsibility_ceiling: str = "R4_methodological_modification"
    constraints: dict[str, Any] = field(default_factory=dict)
    expiration: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.family not in CAPABILITY_FAMILIES:
            raise ScopeValidationError(f"Unknown capability family: {self.family}")
        ops = FAMILY_OPERATIONS.get(self.family, [])
        if self.operation not in ops:
            raise ScopeValidationError(
                f"Unknown operation '{self.operation}' for family '{self.family}'"
            )
        self.allowed_tools = sorted(set(self.allowed_tools))
        self.blocked_tools = sorted(set(self.blocked_tools))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuthorizationEnvelope:
        return cls(
            capability_id=str(data.get("capability_id") or new_capability_id()),
            family=str(data["family"]),
            operation=str(data["operation"]),
            target=dict(data.get("target") or {}),
            allowed_tools=list(data.get("allowed_tools") or []),
            blocked_tools=list(data.get("blocked_tools") or []),
            cardinality=dict(data.get("cardinality") or {"mode": "single"}),
            environment=dict(data.get("environment") or {}),
            responsibility_ceiling=str(
                data.get("responsibility_ceiling") or "R4_methodological_modification"
            ),
            constraints=dict(data.get("constraints") or {}),
            expiration=dict(data.get("expiration") or {}),
        )


def _operation_rank(family: str, operation: str) -> int:
    ops = FAMILY_OPERATIONS[family]
    return ops.index(operation)


def _target_is_narrower_or_equal(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """True if a is same or more specific than b (subset of bindings)."""
    if not b:
        return True
    for key, value in b.items():
        if key not in a:
            return False
        if a[key] != value:
            return False
    return True


def _cardinality_is_narrower_or_equal(a: dict[str, Any], b: dict[str, Any]) -> bool:
    mode_rank = {"single": 0, "bounded": 1, "unbounded": 2}
    a_mode = str(a.get("mode", "single"))
    b_mode = str(b.get("mode", "single"))
    if mode_rank.get(a_mode, 99) > mode_rank.get(b_mode, 99):
        return False
    a_max = a.get("max")
    b_max = b.get("max")
    if b_max is not None and a_max is not None and int(a_max) > int(b_max):
        return False
    if b_max is not None and a_max is None and a_mode != "single":
        return False
    return True


def _environment_is_narrower_or_equal(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return _target_is_narrower_or_equal(a, b)


def _responsibility_is_lower_or_equal(a: str, b: str) -> bool:
    return RESPONSIBILITY_RANK.get(a, 99) <= RESPONSIBILITY_RANK.get(b, 99)


def _expiration_is_shorter_or_equal(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Compare absolute/relative expiration when both present; empty outer is wider."""
    if not b:
        return True
    if not a:
        return False
    a_abs = a.get("absolute_expiration") or a.get("expires_after")
    b_abs = b.get("absolute_expiration") or b.get("expires_after")
    if a_abs is None:
        return b_abs is None
    if b_abs is None:
        return True
    return str(a_abs) <= str(b_abs)


def envelope_is_narrower(inner: AuthorizationEnvelope, outer: AuthorizationEnvelope) -> bool:
    """True if inner is a capability-set subset of outer (strict or equal subset rules)."""
    if inner.family != outer.family:
        return False
    if _operation_rank(inner.family, inner.operation) > _operation_rank(
        outer.family, outer.operation
    ):
        return False
    if not _target_is_narrower_or_equal(inner.target, outer.target):
        return False
    if not set(inner.allowed_tools).issubset(set(outer.allowed_tools)):
        # Wildcard outer allows any tool not blocked
        if "*" not in outer.allowed_tools:
            return False
    if not _cardinality_is_narrower_or_equal(inner.cardinality, outer.cardinality):
        return False
    if not _environment_is_narrower_or_equal(inner.environment, outer.environment):
        return False
    if not _responsibility_is_lower_or_equal(
        inner.responsibility_ceiling, outer.responsibility_ceiling
    ):
        return False
    if not _expiration_is_shorter_or_equal(inner.expiration, outer.expiration):
        return False
    # Inner must block at least what outer blocks
    if not set(outer.blocked_tools).issubset(set(inner.blocked_tools)):
        return False
    return True


def envelope_contains(outer: AuthorizationEnvelope, inner: AuthorizationEnvelope) -> bool:
    """True if outer contains (is equal to or wider than) inner."""
    return envelope_is_narrower(inner, outer)


def envelope_intersection(
    a: AuthorizationEnvelope, b: AuthorizationEnvelope
) -> AuthorizationEnvelope:
    """Safe intersection of two compatible envelopes; raises structured conflict otherwise."""
    if a.family != b.family:
        raise EnvelopeConflictError(
            "Cross-family envelopes are incomparable",
            conflict={
                "type": "family_mismatch",
                "left_family": a.family,
                "right_family": b.family,
                "left_capability_id": a.capability_id,
                "right_capability_id": b.capability_id,
            },
        )

    left_op = _operation_rank(a.family, a.operation)
    right_op = _operation_rank(b.family, b.operation)
    operation = a.operation if left_op <= right_op else b.operation

    # Target must agree where both specify
    target: dict[str, Any] = {}
    keys = set(a.target) | set(b.target)
    for key in keys:
        if key in a.target and key in b.target and a.target[key] != b.target[key]:
            raise EnvelopeConflictError(
                f"Incompatible target binding for '{key}'",
                conflict={
                    "type": "target_conflict",
                    "key": key,
                    "left": a.target[key],
                    "right": b.target[key],
                },
            )
        target[key] = a.target[key] if key in a.target else b.target[key]

    env: dict[str, Any] = {}
    env_keys = set(a.environment) | set(b.environment)
    for key in env_keys:
        left_env = a.environment.get(key)
        right_env = b.environment.get(key)
        if key in a.environment and key in b.environment and left_env != right_env:
            raise EnvelopeConflictError(
                f"Incompatible environment binding for '{key}'",
                conflict={
                    "type": "environment_conflict",
                    "key": key,
                    "left": left_env,
                    "right": right_env,
                },
            )
        env[key] = a.environment[key] if key in a.environment else b.environment[key]

    if "*" in a.allowed_tools:
        allowed = sorted(set(b.allowed_tools))
    elif "*" in b.allowed_tools:
        allowed = sorted(set(a.allowed_tools))
    else:
        allowed = sorted(set(a.allowed_tools) & set(b.allowed_tools))

    blocked = sorted(set(a.blocked_tools) | set(b.blocked_tools))
    allowed = [t for t in allowed if t not in blocked]

    a_resp = RESPONSIBILITY_RANK.get(a.responsibility_ceiling, 99)
    b_resp = RESPONSIBILITY_RANK.get(b.responsibility_ceiling, 99)
    responsibility = (
        a.responsibility_ceiling if a_resp <= b_resp else b.responsibility_ceiling
    )

    card_a = a.cardinality
    card_b = b.cardinality
    cardinality = card_a if _cardinality_is_narrower_or_equal(card_a, card_b) else card_b

    exp_a = a.expiration
    exp_b = b.expiration
    if not exp_a:
        expiration = dict(exp_b)
    elif not exp_b:
        expiration = dict(exp_a)
    else:
        expiration = exp_a if _expiration_is_shorter_or_equal(exp_a, exp_b) else exp_b

    constraints = {**a.constraints, **b.constraints}

    return AuthorizationEnvelope(
        family=a.family,
        operation=operation,
        target=target,
        allowed_tools=allowed,
        blocked_tools=blocked,
        cardinality=cardinality,
        environment=env,
        responsibility_ceiling=responsibility,
        constraints=constraints,
        expiration=expiration,
    )


def envelope_difference(
    a: AuthorizationEnvelope, b: AuthorizationEnvelope
) -> dict[str, Any]:
    """Describe what a allows that b does not (structured diff, not a new envelope)."""
    return {
        "same_family": a.family == b.family,
        "family": a.family if a.family == b.family else {"left": a.family, "right": b.family},
        "tools_only_in_left": sorted(set(a.allowed_tools) - set(b.allowed_tools)),
        "tools_only_in_right": sorted(set(b.allowed_tools) - set(a.allowed_tools)),
        "blocked_only_in_left": sorted(set(a.blocked_tools) - set(b.blocked_tools)),
        "operation_left": a.operation,
        "operation_right": b.operation,
        "contains_left_in_right": envelope_contains(b, a) if a.family == b.family else False,
        "contains_right_in_left": envelope_contains(a, b) if a.family == b.family else False,
    }


def intersect_approving_envelopes(
    envelopes: list[AuthorizationEnvelope],
) -> AuthorizationEnvelope:
    """Safe intersection of all approving envelopes; incompatible → structured conflict."""
    if not envelopes:
        raise ScopeValidationError("No approving envelopes to intersect")
    result = envelopes[0]
    for env in envelopes[1:]:
        result = envelope_intersection(result, env)
    return result


def envelope_from_legacy_scope(
    scope_name: str,
    *,
    allowed_tools: list[str] | None = None,
    blocked_tools: list[str] | None = None,
    target: dict[str, Any] | None = None,
    environment: dict[str, Any] | None = None,
    responsibility_ceiling: str | None = None,
    expiration: dict[str, Any] | None = None,
    cardinality: dict[str, Any] | None = None,
) -> AuthorizationEnvelope:
    """Bridge legacy total-order scope names into AuthorizationEnvelope."""
    if scope_name not in LEGACY_SCOPE_TO_CAPABILITY:
        raise ScopeValidationError(f"Unknown approval scope: {scope_name}")
    family, operation = LEGACY_SCOPE_TO_CAPABILITY[scope_name]
    return AuthorizationEnvelope(
        family=family,
        operation=operation,
        target=dict(target or {}),
        allowed_tools=list(allowed_tools or []),
        blocked_tools=list(blocked_tools or []),
        cardinality=dict(cardinality or {"mode": "single"}),
        environment=dict(environment or {}),
        responsibility_ceiling=responsibility_ceiling or "R4_methodological_modification",
        expiration=dict(expiration or {}),
    )


def legacy_scope_for_envelope(envelope: AuthorizationEnvelope) -> str | None:
    """Best-effort reverse map for transitional artifacts."""
    for name, (family, operation) in LEGACY_SCOPE_TO_CAPABILITY.items():
        if family == envelope.family and operation == envelope.operation:
            return name
    return None
