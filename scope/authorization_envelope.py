"""AuthorizationEnvelope capability partial order (SCOPE 2.x).

Cross-family envelopes are incomparable. Vocabulary and schema are owned by
``scientific-authorization-contracts`` — this module must not redefine them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from scope.contract_loader import (
    ENVELOPE_VERSION,
    authorization_schema_provenance,
    capability_families,
    constraint_types,
    family_operations,
    legacy_scope_migration,
    responsibility_rank,
    target_types,
)
from scope.errors import ScopeValidationError
from scope.ids import new_capability_id

# Loaded once from shared contracts (no duplicate hardcoded vocabulary).
CAPABILITY_FAMILIES: frozenset[str] = capability_families()
FAMILY_OPERATIONS: dict[str, list[str]] = family_operations()
RESPONSIBILITY_RANK: dict[str, int] = responsibility_rank()
LEGACY_SCOPE_TO_CAPABILITY: dict[str, tuple[str, str]] = legacy_scope_migration()
TARGET_TYPES: frozenset[str] = target_types()
CONSTRAINT_TYPES: dict[str, dict[str, Any]] = constraint_types()


class EnvelopeConflictError(ScopeValidationError):
    """Raised when envelopes cannot be safely intersected."""

    def __init__(self, message: str, *, conflict: dict[str, Any]) -> None:
        super().__init__(message)
        self.conflict = conflict


class IncomparableError(ScopeValidationError):
    """Raised for cross-family or otherwise incomparable envelope comparisons."""

    def __init__(self, message: str = "incomparable") -> None:
        super().__init__(message)
        self.result = "incomparable"


def _parse_iso_utc(value: str | None) -> datetime | None:
    if value is None or value == "":
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ScopeValidationError(f"Invalid absolute_expiration timestamp: {value}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _operation_rank(family: str, operation: str) -> int:
    ops = FAMILY_OPERATIONS[family]
    if operation not in ops:
        raise ScopeValidationError(
            f"Unknown operation '{operation}' for family '{family}'"
        )
    return ops.index(operation)


def _normalize_cardinality(raw: dict[str, Any] | None) -> dict[str, Any]:
    data = dict(raw or {"mode": "unbounded"})
    mode = str(data.get("mode") or "unbounded")
    maximum_uses = data.get("maximum_uses")
    if maximum_uses is None and data.get("max") is not None:
        maximum_uses = data.get("max")
    maximum_items = data.get("maximum_items")
    if mode == "single":
        if maximum_uses is None:
            maximum_uses = 1
        if maximum_items is None:
            maximum_items = 1
    result: dict[str, Any] = {
        "mode": mode,
        "maximum_uses": maximum_uses,
        "maximum_items": maximum_items,
    }
    if "consumed_uses" in data:
        result["consumed_uses"] = int(data["consumed_uses"])
    return result


def _normalize_expiration(raw: dict[str, Any] | None) -> dict[str, Any]:
    data = dict(raw or {})
    events: list[str] = []
    if isinstance(data.get("expires_after"), list):
        events.extend(str(e) for e in data["expires_after"])
    elif data.get("expires_on"):
        events.append(str(data["expires_on"]))
    abs_exp = data.get("absolute_expiration")
    result: dict[str, Any] = {
        "absolute_expiration": abs_exp if abs_exp not in ("",) else None,
        "expires_after": sorted(set(events)),
    }
    if data.get("mode"):
        result["mode"] = data["mode"]
    return result


def _normalize_target(raw: dict[str, Any] | None) -> dict[str, Any]:
    data = dict(raw or {})
    if not data:
        return {}
    if "type" not in data:
        if "protocol_id" in data:
            data["type"] = "protocol"
        elif "queue_entry_id" in data:
            data["type"] = "queue_entry"
        elif "dataset_id" in data:
            data["type"] = "dataset"
        elif "publication_id" in data:
            data["type"] = "publication"
        elif "memory_namespace" in data:
            data["type"] = "memory_namespace"
        elif "instrument_id" in data:
            data["type"] = "instrument"
        elif "sample_set_id" in data:
            data["type"] = "sample_set"
        elif "tool_id" in data:
            data["type"] = "tool_permission"
        else:
            data["type"] = "protocol"
    if data["type"] not in TARGET_TYPES:
        raise ScopeValidationError(f"Unknown target type: {data['type']}")
    return data


@dataclass
class AuthorizationEnvelope:
    """Capability-limited authorization unit (partial order, not total hierarchy)."""

    family: str
    operation: str
    capability_id: str = field(default_factory=new_capability_id)
    envelope_version: str = ENVELOPE_VERSION
    target: dict[str, Any] = field(default_factory=dict)
    allowed_tools: list[str] = field(default_factory=list)
    blocked_tools: list[str] = field(default_factory=list)
    cardinality: dict[str, Any] = field(default_factory=lambda: _normalize_cardinality(None))
    environment: dict[str, Any] = field(default_factory=dict)
    responsibility_ceiling: str = "R4_methodological_modification"
    constraints: dict[str, Any] = field(default_factory=dict)
    expiration: dict[str, Any] = field(default_factory=lambda: _normalize_expiration(None))

    def __post_init__(self) -> None:
        if self.envelope_version != ENVELOPE_VERSION:
            raise ScopeValidationError(
                f"Unsupported envelope_version: {self.envelope_version}"
            )
        if self.family not in CAPABILITY_FAMILIES:
            raise ScopeValidationError(f"Unknown capability family: {self.family}")
        ops = FAMILY_OPERATIONS.get(self.family, [])
        if self.operation not in ops:
            raise ScopeValidationError(
                f"Unknown operation '{self.operation}' for family '{self.family}'"
            )
        if self.responsibility_ceiling not in RESPONSIBILITY_RANK:
            raise ScopeValidationError(
                f"Unknown responsibility_ceiling: {self.responsibility_ceiling}"
            )
        self.target = _normalize_target(self.target)
        self.cardinality = _normalize_cardinality(self.cardinality)
        self.expiration = _normalize_expiration(self.expiration)
        self.allowed_tools = sorted(set(self.allowed_tools))
        self.blocked_tools = sorted(set(self.blocked_tools))
        validate_constraints(self.constraints)

    def to_dict(self) -> dict[str, Any]:
        return {
            "envelope_version": self.envelope_version,
            "capability_id": self.capability_id,
            "family": self.family,
            "operation": self.operation,
            "target": dict(self.target),
            "allowed_tools": list(self.allowed_tools),
            "blocked_tools": list(self.blocked_tools),
            "cardinality": dict(self.cardinality),
            "environment": dict(self.environment),
            "responsibility_ceiling": self.responsibility_ceiling,
            "constraints": dict(self.constraints),
            "expiration": dict(self.expiration),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuthorizationEnvelope:
        return cls(
            envelope_version=str(data.get("envelope_version") or ENVELOPE_VERSION),
            capability_id=str(data.get("capability_id") or new_capability_id()),
            family=str(data["family"]),
            operation=str(data["operation"]),
            target=dict(data.get("target") or {}),
            allowed_tools=list(data.get("allowed_tools") or []),
            blocked_tools=list(data.get("blocked_tools") or []),
            cardinality=dict(data.get("cardinality") or {"mode": "unbounded"}),
            environment=dict(data.get("environment") or {}),
            responsibility_ceiling=str(
                data.get("responsibility_ceiling") or "R4_methodological_modification"
            ),
            constraints=dict(data.get("constraints") or {}),
            expiration=dict(data.get("expiration") or {}),
        )


def validate_constraints(constraints: dict[str, Any]) -> None:
    for key in constraints:
        if key not in CONSTRAINT_TYPES:
            raise ScopeValidationError(
                f"Unknown constraint '{key}' fails closed (not in shared vocabulary)"
            )


def constraint_contains(outer: dict[str, Any], inner: dict[str, Any]) -> bool:
    """True if outer constraints are equal to or weaker than inner (inner ⊆ outer)."""
    validate_constraints(outer)
    validate_constraints(inner)
    keys = set(outer) | set(inner)
    for key in keys:
        spec = CONSTRAINT_TYPES[key]
        algebra = spec["algebra"]
        if key not in outer:
            continue
        if key not in inner:
            return False
        ov, iv = outer[key], inner[key]
        if algebra == "min_upper_bound":
            if float(iv) > float(ov):
                return False
        elif algebra == "max_lower_bound":
            if float(iv) < float(ov):
                return False
        elif algebra == "set_intersection":
            if not set(iv).issubset(set(ov)):
                return False
        elif algebra == "set_union":
            if not set(ov).issubset(set(iv)):
                return False
        elif algebra == "max_requirement":
            order = list(spec.get("ordered_values") or [])
            if order.index(str(iv)) < order.index(str(ov)):
                return False
        elif algebra == "boolean_and":
            if bool(ov) and not bool(iv):
                return False
        elif algebra == "exact_match":
            if ov != iv:
                return False
        else:
            raise ScopeValidationError(f"Unknown constraint algebra: {algebra}")
    return True


def constraint_is_narrower(inner: dict[str, Any], outer: dict[str, Any]) -> bool:
    return constraint_contains(outer, inner)


def constraint_intersection(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    validate_constraints(a)
    validate_constraints(b)
    result: dict[str, Any] = {}
    for key in set(a) | set(b):
        spec = CONSTRAINT_TYPES[key]
        algebra = spec["algebra"]
        if key not in a:
            result[key] = b[key]
            continue
        if key not in b:
            result[key] = a[key]
            continue
        av, bv = a[key], b[key]
        if algebra == "min_upper_bound":
            result[key] = min(float(av), float(bv))
            if spec.get("value_type") == "integer":
                result[key] = int(result[key])
        elif algebra == "max_lower_bound":
            result[key] = max(float(av), float(bv))
            if spec.get("value_type") == "integer":
                result[key] = int(result[key])
        elif algebra == "set_intersection":
            result[key] = sorted(set(av) & set(bv))
        elif algebra == "set_union":
            result[key] = sorted(set(av) | set(bv))
        elif algebra == "max_requirement":
            order = list(spec.get("ordered_values") or [])
            result[key] = order[max(order.index(str(av)), order.index(str(bv)))]
        elif algebra == "boolean_and":
            result[key] = bool(av) and bool(bv)
        elif algebra == "exact_match":
            if av != bv:
                raise EnvelopeConflictError(
                    f"Incompatible constraint '{key}'",
                    conflict={
                        "type": "constraint_conflict",
                        "key": key,
                        "left": av,
                        "right": bv,
                    },
                )
            result[key] = av
        else:
            raise ScopeValidationError(f"Unknown constraint algebra: {algebra}")
    return result


def constraint_difference(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    validate_constraints(a)
    validate_constraints(b)
    return {
        "only_in_left": {k: a[k] for k in a if k not in b or a[k] != b.get(k)},
        "only_in_right": {k: b[k] for k in b if k not in a or b[k] != a.get(k)},
        "left_contains_right": constraint_contains(a, b),
        "right_contains_left": constraint_contains(b, a),
    }


def target_is_narrower_or_equal(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Typed target containment: inner may only add bindings or keep equal values."""
    if not b:
        return True
    if not a:
        return False
    a_n = _normalize_target(a)
    b_n = _normalize_target(b)
    if a_n.get("type") != b_n.get("type"):
        return False
    for key, value in b_n.items():
        if key not in a_n:
            return False
        if a_n[key] != value:
            return False
    return True


def target_intersection(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    if not a:
        return dict(b)
    if not b:
        return dict(a)
    a_n = _normalize_target(a)
    b_n = _normalize_target(b)
    if a_n.get("type") != b_n.get("type"):
        raise EnvelopeConflictError(
            "Incompatible target types",
            conflict={
                "type": "target_conflict",
                "left": a_n.get("type"),
                "right": b_n.get("type"),
            },
        )
    result: dict[str, Any] = {}
    for key in set(a_n) | set(b_n):
        if key in a_n and key in b_n and a_n[key] != b_n[key]:
            raise EnvelopeConflictError(
                f"Incompatible target binding for '{key}'",
                conflict={
                    "type": "target_conflict",
                    "key": key,
                    "left": a_n[key],
                    "right": b_n[key],
                },
            )
        result[key] = a_n[key] if key in a_n else b_n[key]
    return result


def _cardinality_is_narrower_or_equal(a: dict[str, Any], b: dict[str, Any]) -> bool:
    mode_rank = {"single": 0, "bounded": 1, "unbounded": 2}
    a_n = _normalize_cardinality(a)
    b_n = _normalize_cardinality(b)
    if mode_rank.get(a_n["mode"], 99) > mode_rank.get(b_n["mode"], 99):
        return False
    for field_name in ("maximum_uses", "maximum_items"):
        a_max = a_n.get(field_name)
        b_max = b_n.get(field_name)
        if b_max is not None and a_max is not None and int(a_max) > int(b_max):
            return False
        if b_max is not None and a_max is None and a_n["mode"] != "single":
            return False
    return True


def _cardinality_intersection(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    a_n = _normalize_cardinality(a)
    b_n = _normalize_cardinality(b)
    return a_n if _cardinality_is_narrower_or_equal(a_n, b_n) else b_n


def _environment_is_narrower_or_equal(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if not b:
        return True
    for key, value in b.items():
        if key not in a or a[key] != value:
            return False
    return True


def _environment_intersection(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in set(a) | set(b):
        if key in a and key in b and a[key] != b[key]:
            raise EnvelopeConflictError(
                f"Incompatible environment binding for '{key}'",
                conflict={
                    "type": "environment_conflict",
                    "key": key,
                    "left": a[key],
                    "right": b[key],
                },
            )
        result[key] = a[key] if key in a else b[key]
    return result


def _responsibility_is_lower_or_equal(a: str, b: str) -> bool:
    return RESPONSIBILITY_RANK.get(a, 99) <= RESPONSIBILITY_RANK.get(b, 99)


def expiration_is_shorter_or_equal(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """True if a is equal to or more restrictive than b (structured, never string-order)."""
    a_n = _normalize_expiration(a)
    b_n = _normalize_expiration(b)
    if not b_n.get("absolute_expiration") and not b_n.get("expires_after"):
        return True
    if not a_n.get("absolute_expiration") and not a_n.get("expires_after"):
        return False

    a_abs = _parse_iso_utc(a_n.get("absolute_expiration"))
    b_abs = _parse_iso_utc(b_n.get("absolute_expiration"))
    if b_abs is not None:
        if a_abs is None or a_abs > b_abs:
            return False

    b_events = set(b_n.get("expires_after") or [])
    a_events = set(a_n.get("expires_after") or [])
    if b_events and not b_events.issubset(a_events):
        return False
    return True


def expiration_intersection(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    a_n = _normalize_expiration(a)
    b_n = _normalize_expiration(b)
    a_abs = _parse_iso_utc(a_n.get("absolute_expiration"))
    b_abs = _parse_iso_utc(b_n.get("absolute_expiration"))
    if a_abs is None:
        abs_exp = b_n.get("absolute_expiration")
    elif b_abs is None:
        abs_exp = a_n.get("absolute_expiration")
    else:
        abs_exp = (a_abs if a_abs <= b_abs else b_abs).strftime("%Y-%m-%dT%H:%M:%SZ")
    events = sorted(set(a_n.get("expires_after") or []) | set(b_n.get("expires_after") or []))
    return {"absolute_expiration": abs_exp, "expires_after": events}


def envelope_is_narrower(inner: AuthorizationEnvelope, outer: AuthorizationEnvelope) -> bool:
    """True if inner is a capability-set subset of outer."""
    if inner.family != outer.family:
        return False
    if _operation_rank(inner.family, inner.operation) > _operation_rank(
        outer.family, outer.operation
    ):
        return False
    if not target_is_narrower_or_equal(inner.target, outer.target):
        return False
    if not set(inner.allowed_tools).issubset(set(outer.allowed_tools)):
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
    if not expiration_is_shorter_or_equal(inner.expiration, outer.expiration):
        return False
    if not set(outer.blocked_tools).issubset(set(inner.blocked_tools)):
        return False
    if not constraint_is_narrower(inner.constraints, outer.constraints):
        return False
    return True


def envelope_contains(outer: AuthorizationEnvelope, inner: AuthorizationEnvelope) -> bool:
    """True if outer contains (is equal to or wider than) inner."""
    return envelope_is_narrower(inner, outer)


def compare_envelopes(a: AuthorizationEnvelope, b: AuthorizationEnvelope) -> str:
    """Return 'equal', 'narrower', 'wider', or 'incomparable'."""
    if a.family != b.family:
        return "incomparable"
    a_in_b = envelope_is_narrower(a, b)
    b_in_a = envelope_is_narrower(b, a)
    if a_in_b and b_in_a:
        return "equal"
    if a_in_b:
        return "narrower"
    if b_in_a:
        return "wider"
    return "incomparable"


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
                "result": "incomparable",
            },
        )

    left_op = _operation_rank(a.family, a.operation)
    right_op = _operation_rank(b.family, b.operation)
    operation = a.operation if left_op <= right_op else b.operation

    target = target_intersection(a.target, b.target)
    env = _environment_intersection(a.environment, b.environment)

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

    cardinality = _cardinality_intersection(a.cardinality, b.cardinality)
    expiration = expiration_intersection(a.expiration, b.expiration)
    constraints = constraint_intersection(a.constraints, b.constraints)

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
        "result": compare_envelopes(a, b),
        "family": a.family if a.family == b.family else {"left": a.family, "right": b.family},
        "tools_only_in_left": sorted(set(a.allowed_tools) - set(b.allowed_tools)),
        "tools_only_in_right": sorted(set(b.allowed_tools) - set(a.allowed_tools)),
        "blocked_only_in_left": sorted(set(a.blocked_tools) - set(b.blocked_tools)),
        "operation_left": a.operation,
        "operation_right": b.operation,
        "constraint_difference": constraint_difference(a.constraints, b.constraints),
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
    constraints: dict[str, Any] | None = None,
) -> AuthorizationEnvelope:
    """Bridge legacy total-order scope names into AuthorizationEnvelope."""
    if scope_name not in LEGACY_SCOPE_TO_CAPABILITY:
        raise ScopeValidationError(f"Unknown approval scope: {scope_name}")
    family, operation = LEGACY_SCOPE_TO_CAPABILITY[scope_name]
    single_use_scopes = {"single_validation_run_draft", "robot_queue_submission"}
    default_card = (
        {"mode": "single", "maximum_uses": 1, "maximum_items": 1}
        if scope_name in single_use_scopes
        else {"mode": "unbounded"}
    )
    return AuthorizationEnvelope(
        family=family,
        operation=operation,
        target=dict(target or {}),
        allowed_tools=list(allowed_tools or []),
        blocked_tools=list(blocked_tools or []),
        cardinality=dict(cardinality or default_card),
        environment=dict(environment or {}),
        responsibility_ceiling=responsibility_ceiling or "R4_methodological_modification",
        constraints=dict(constraints or {}),
        expiration=dict(expiration or {}),
    )


def legacy_scope_for_envelope(envelope: AuthorizationEnvelope) -> str | None:
    """Best-effort reverse map for transitional display artifacts."""
    # Prefer non-deprecated aliases when multiple legacy names share a capability.
    preferred = (
        "clarification_only",
        "protocol_draft",
        "protocol_diff_review",
        "single_validation_plan",
        "single_validation_run_draft",
        "active_protocol_update",
        "single_run_queue_priority",
        "bounded_batch_priority",
        "tool_permission_escalation",
        "execution_payload_preparation",
        "robot_queue_submission",
        "publication_claim",
        "scientific_memory_import",
        "draft_recommendation",
        "hypothesis_discussion",
        "evidence_interpretation_only",
    )
    matches = [
        name
        for name, (family, operation) in LEGACY_SCOPE_TO_CAPABILITY.items()
        if family == envelope.family and operation == envelope.operation
    ]
    if not matches:
        return None
    for name in preferred:
        if name in matches:
            return name
    return matches[0]


def forbid_legacy_scalar_authorization(*, production: bool, institutional: bool) -> None:
    """Institutional/production profiles must not authorize from legacy scalars alone."""
    if production or institutional:
        raise ScopeValidationError(
            "Legacy scalar scopes are forbidden as authorization drivers in "
            "institutional/production profiles; provide approved_authorization_envelope"
        )


def schema_provenance_fields() -> dict[str, str]:
    """Schema version + hash embedded on decisions and grants."""
    return authorization_schema_provenance()
