"""WS2 algebra correctness tests against the shared contracts package."""

from __future__ import annotations

import pytest

from scientific_authorization_contracts import (
    AuthorizationEnvelope,
    EnvelopeConflictError,
    EnvelopeValidationError,
    constraint_intersection,
    envelope_intersection,
    ensure_constraint_registry_complete,
)
from scientific_authorization_contracts.constraints import constraint_registry
from scientific_authorization_contracts.loaders import constraint_types


def _base(**overrides):
    data = {
        "family": "protocol",
        "operation": "draft",
        "allowed_tools": ["protocol_editor.draft_change"],
        "target": {"type": "protocol", "protocol_id": "protocol-v3"},
        "environment": {"tenant_id": "lab-a"},
        "cardinality": {"mode": "bounded", "maximum_uses": 5, "maximum_items": 3},
        "constraints": {},
        "expiration": {},
    }
    data.update(overrides)
    return AuthorizationEnvelope.from_dict(data)


def test_required_boolean_intersection_preserves_true() -> None:
    a = _base(constraints={"requires_recording": True, "single_use": False})
    b = _base(constraints={"requires_recording": False, "single_use": True})
    result = envelope_intersection(a, b)
    assert result.constraints["requires_recording"] is True
    assert result.constraints["single_use"] is True
    assert result.constraints.get("requires_pf_core_trace") is None


def test_permission_boolean_intersection_is_monotone() -> None:
    a = _base(constraints={"allow_unattended_execution": True})
    b = _base(constraints={"allow_unattended_execution": False})
    result = envelope_intersection(a, b)
    assert result.constraints["allow_unattended_execution"] is False


def test_cardinality_intersection_combines_independent_bounds() -> None:
    a = _base(cardinality={"mode": "bounded", "maximum_uses": 5, "maximum_items": 2})
    b = _base(cardinality={"mode": "bounded", "maximum_uses": 3, "maximum_items": 9})
    result = envelope_intersection(a, b)
    assert result.cardinality["maximum_uses"] == 3
    assert result.cardinality["maximum_items"] == 2
    assert result.cardinality["mode"] == "bounded"


def test_target_intersection_rejects_different_protocols() -> None:
    a = _base(target={"type": "protocol", "protocol_id": "p1"})
    b = _base(target={"type": "protocol", "protocol_id": "p2"})
    with pytest.raises(EnvelopeConflictError) as exc:
        envelope_intersection(a, b)
    assert exc.value.conflict["type"] == "target_conflict"


def test_environment_intersection_rejects_different_tenants() -> None:
    a = _base(environment={"tenant_id": "lab-a"})
    b = _base(environment={"tenant_id": "lab-b"})
    with pytest.raises(EnvelopeConflictError) as exc:
        envelope_intersection(a, b)
    assert exc.value.conflict["type"] == "environment_conflict"


def test_expiration_intersection_uses_earliest_timestamp() -> None:
    a = _base(expiration={"absolute_expiration": "2027-06-01T00:00:00Z", "expires_after": ["a"]})
    b = _base(expiration={"absolute_expiration": "2026-01-01T00:00:00Z", "expires_after": ["b"]})
    result = envelope_intersection(a, b)
    assert result.expiration["absolute_expiration"] == "2026-01-01T00:00:00Z"
    assert result.expiration["expires_after"] == ["a", "b"]


def test_unknown_constraint_fails_closed() -> None:
    with pytest.raises(EnvelopeValidationError, match="Unknown constraint"):
        _base(constraints={"not_a_real_constraint": True})


def test_every_constraint_has_runtime_evaluator() -> None:
    ensure_constraint_registry_complete()
    registry = constraint_registry()
    for key in constraint_types():
        handler = registry[key]
        assert callable(handler.contains)
        assert callable(handler.intersection)
        assert callable(handler.difference)
        assert callable(handler.runtime_evaluator)


def test_boolean_or_constraint_intersection_direct() -> None:
    result = constraint_intersection(
        {"requires_pf_core_trace": True},
        {"requires_pf_core_trace": False},
    )
    assert result["requires_pf_core_trace"] is True
