"""AuthorizationEnvelope compatibility facade.

Algebra lives in ``scientific-authorization-contracts``. This module re-exports
shared symbols and provides SCOPE-only bridges (legacy display maps, error
subclassing for ``ScopeValidationError``).
"""

from __future__ import annotations

from typing import Any, Callable, TypeVar

from scientific_authorization_contracts import (
    AuthorizationEnvelope as _SharedAuthorizationEnvelope,
)
from scientific_authorization_contracts import (
    EnvelopeConflictError as _SharedEnvelopeConflictError,
)
from scientific_authorization_contracts import (
    EnvelopeValidationError as _SharedEnvelopeValidationError,
)
from scientific_authorization_contracts import (
    compare_envelopes as _shared_compare_envelopes,
)
from scientific_authorization_contracts import (
    constraint_contains as _shared_constraint_contains,
)
from scientific_authorization_contracts import (
    constraint_difference as _shared_constraint_difference,
)
from scientific_authorization_contracts import (
    constraint_intersection as _shared_constraint_intersection,
)
from scientific_authorization_contracts import (
    envelope_contains as _shared_envelope_contains,
)
from scientific_authorization_contracts import (
    envelope_difference as _shared_envelope_difference,
)
from scientific_authorization_contracts import (
    envelope_from_legacy_scope as _shared_envelope_from_legacy_scope,
)
from scientific_authorization_contracts import (
    envelope_intersection as _shared_envelope_intersection,
)
from scientific_authorization_contracts import (
    envelope_is_narrower as _shared_envelope_is_narrower,
)
from scientific_authorization_contracts import (
    intersect_approving_envelopes as _shared_intersect_approving_envelopes,
)
from scientific_authorization_contracts import (
    validate_constraints as _shared_validate_constraints,
)
from scientific_authorization_contracts.cardinality import (
    cardinality_intersection as _cardinality_intersection,
)
from scientific_authorization_contracts.cardinality import (
    cardinality_is_narrower_or_equal as _cardinality_is_narrower_or_equal,
)
from scientific_authorization_contracts.cardinality import (
    normalize_cardinality as _normalize_cardinality,
)
from scientific_authorization_contracts.environments import (
    environment_intersection as _environment_intersection,
)
from scientific_authorization_contracts.environments import (
    environment_is_narrower_or_equal as _environment_is_narrower_or_equal,
)
from scientific_authorization_contracts.expiration import (
    expiration_intersection as _shared_expiration_intersection,
)
from scientific_authorization_contracts.expiration import (
    expiration_is_shorter_or_equal as _shared_expiration_is_shorter_or_equal,
)
from scientific_authorization_contracts.expiration import (
    normalize_expiration as _normalize_expiration,
)
from scientific_authorization_contracts.expiration import parse_iso_utc as _parse_iso_utc
from scientific_authorization_contracts.operations import (
    operation_covers as _operation_covers,
)
from scientific_authorization_contracts.operations import (
    operation_is_narrower_or_equal as _operation_is_narrower_or_equal,
)
from scientific_authorization_contracts.operations import (
    operation_rank as _operation_rank,
)
from scientific_authorization_contracts.targets import (
    normalize_target as _normalize_target,
)
from scientific_authorization_contracts.targets import (
    target_intersection as _shared_target_intersection,
)
from scientific_authorization_contracts.targets import (
    target_is_narrower_or_equal as _shared_target_is_narrower_or_equal,
)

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

CAPABILITY_FAMILIES: frozenset[str] = capability_families()
FAMILY_OPERATIONS: dict[str, list[str]] = family_operations()
RESPONSIBILITY_RANK: dict[str, int] = responsibility_rank()
LEGACY_SCOPE_TO_CAPABILITY: dict[str, tuple[str, str]] = legacy_scope_migration()
TARGET_TYPES: frozenset[str] = target_types()
CONSTRAINT_TYPES: dict[str, dict[str, Any]] = constraint_types()

_T = TypeVar("_T")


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


class EnvelopeValidationError(ScopeValidationError):
    def __init__(self, message: str, *, errors: list[str] | None = None) -> None:
        super().__init__(message)
        self.errors = list(errors or [message])


def _translate(exc: Exception) -> Exception:
    if isinstance(exc, _SharedEnvelopeConflictError):
        return EnvelopeConflictError(str(exc), conflict=dict(exc.conflict))
    if isinstance(exc, _SharedEnvelopeValidationError):
        return EnvelopeValidationError(
            str(exc), errors=list(getattr(exc, "errors", [str(exc)]))
        )
    return exc


class AuthorizationEnvelope(_SharedAuthorizationEnvelope):
    """SCOPE-facing envelope that raises ScopeValidationError subclasses."""

    def __post_init__(self) -> None:
        try:
            super().__post_init__()
        except (_SharedEnvelopeConflictError, _SharedEnvelopeValidationError) as exc:
            raise _translate(exc) from exc

    @classmethod
    def from_dict(cls, data: dict[str, Any], **kwargs: Any) -> AuthorizationEnvelope:
        try:
            return super().from_dict(data, **kwargs)
        except (_SharedEnvelopeConflictError, _SharedEnvelopeValidationError) as exc:
            raise _translate(exc) from exc


def _wrap(fn: Callable[..., _T]) -> Callable[..., _T]:
    def wrapped(*args: Any, **kwargs: Any) -> _T:
        try:
            return fn(*args, **kwargs)
        except (_SharedEnvelopeConflictError, _SharedEnvelopeValidationError) as exc:
            raise _translate(exc) from exc

    wrapped.__name__ = getattr(fn, "__name__", "wrapped")
    wrapped.__doc__ = fn.__doc__
    return wrapped


envelope_contains = _wrap(_shared_envelope_contains)
envelope_is_narrower = _wrap(_shared_envelope_is_narrower)
envelope_intersection = _wrap(_shared_envelope_intersection)
envelope_difference = _wrap(_shared_envelope_difference)
compare_envelopes = _wrap(_shared_compare_envelopes)
intersect_approving_envelopes = _wrap(_shared_intersect_approving_envelopes)
constraint_contains = _wrap(_shared_constraint_contains)
constraint_intersection = _wrap(_shared_constraint_intersection)
constraint_difference = _wrap(_shared_constraint_difference)
validate_constraints = _wrap(_shared_validate_constraints)
target_is_narrower_or_equal = _wrap(_shared_target_is_narrower_or_equal)
target_intersection = _wrap(_shared_target_intersection)
expiration_is_shorter_or_equal = _wrap(_shared_expiration_is_shorter_or_equal)
expiration_intersection = _wrap(_shared_expiration_intersection)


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
    try:
        return _shared_envelope_from_legacy_scope(
            scope_name,
            allowed_tools=allowed_tools,
            blocked_tools=blocked_tools,
            target=target,
            environment=environment,
            responsibility_ceiling=responsibility_ceiling,
            expiration=expiration,
            cardinality=cardinality,
            constraints=constraints,
        )
    except _SharedEnvelopeValidationError as exc:
        raise ScopeValidationError(str(exc)) from exc


def legacy_scope_for_envelope(envelope: AuthorizationEnvelope) -> str | None:
    """Best-effort reverse map for transitional display artifacts."""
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


def constraint_is_narrower(inner: dict[str, Any], outer: dict[str, Any]) -> bool:
    return constraint_contains(outer, inner)


# Covers-based operation algebra (re-exported for SCOPE callers).
operation_covers = _operation_covers
operation_is_narrower_or_equal = _operation_is_narrower_or_equal
operation_rank = _operation_rank
