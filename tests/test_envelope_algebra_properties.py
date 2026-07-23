"""Additional property tests for envelope algebra (P0-C)."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from scope.authorization_envelope import (
    CAPABILITY_FAMILIES,
    FAMILY_OPERATIONS,
    AuthorizationEnvelope,
    EnvelopeConflictError,
    compare_envelopes,
    constraint_intersection,
    envelope_contains,
    envelope_intersection,
    envelope_is_narrower,
)
from scope.errors import ScopeValidationError


@st.composite
def same_family_envelopes(draw):
    family = draw(st.sampled_from(sorted(CAPABILITY_FAMILIES)))
    ops = FAMILY_OPERATIONS[family]
    op_a = draw(st.sampled_from(ops))
    op_b = draw(st.sampled_from(ops))
    tools = ["t1", "t2", "t3"]
    a = AuthorizationEnvelope(
        family=family,
        operation=op_a,
        allowed_tools=draw(st.lists(st.sampled_from(tools), unique=True, max_size=3)),
        blocked_tools=[],
    )
    b = AuthorizationEnvelope(
        family=family,
        operation=op_b,
        allowed_tools=draw(st.lists(st.sampled_from(tools), unique=True, max_size=3)),
        blocked_tools=[],
    )
    return a, b


@given(same_family_envelopes())
@settings(max_examples=60, deadline=None)
def test_intersection_commutative(pair) -> None:
    a, b = pair
    left = envelope_intersection(a, b)
    right = envelope_intersection(b, a)
    assert left.family == right.family
    assert left.operation == right.operation
    assert set(left.allowed_tools) == set(right.allowed_tools)
    assert set(left.blocked_tools) == set(right.blocked_tools)


@given(same_family_envelopes())
@settings(max_examples=40, deadline=None)
def test_intersection_idempotent(pair) -> None:
    a, _ = pair
    once = envelope_intersection(a, a)
    twice = envelope_intersection(once, a)
    assert once.operation == twice.operation
    assert set(once.allowed_tools) == set(twice.allowed_tools)


@given(same_family_envelopes())
@settings(max_examples=60, deadline=None)
def test_intersection_never_broadens(pair) -> None:
    a, b = pair
    inter = envelope_intersection(a, b)
    assert set(inter.allowed_tools).issubset(set(a.allowed_tools) | {"*"})
    assert set(inter.allowed_tools).issubset(set(b.allowed_tools) | {"*"})


def test_antisymmetry_equal_envelopes() -> None:
    a = AuthorizationEnvelope(family="protocol", operation="draft", allowed_tools=["t1"])
    b = AuthorizationEnvelope(family="protocol", operation="draft", allowed_tools=["t1"])
    assert envelope_contains(a, b) and envelope_contains(b, a)
    assert compare_envelopes(a, b) == "equal"


def test_transitivity_within_family() -> None:
    wide = AuthorizationEnvelope(
        family="protocol",
        operation="update_active",
        allowed_tools=["a", "b", "c"],
        blocked_tools=[],
    )
    mid = AuthorizationEnvelope(
        family="protocol",
        operation="diff_review",
        allowed_tools=["a", "b"],
        blocked_tools=[],
    )
    narrow = AuthorizationEnvelope(
        family="protocol",
        operation="draft",
        allowed_tools=["a"],
        blocked_tools=[],
    )
    assert envelope_is_narrower(mid, wide)
    assert envelope_is_narrower(narrow, mid)
    assert envelope_is_narrower(narrow, wide)


def test_unknown_constraint_fail_closed() -> None:
    with pytest.raises(ScopeValidationError, match="Unknown constraint"):
        AuthorizationEnvelope(
            family="protocol",
            operation="draft",
            allowed_tools=["t1"],
            constraints={"totally_unknown_constraint": 1},
        )


def test_constraint_intersection_min_upper_bound() -> None:
    result = constraint_intersection(
        {"maximum_temperature": 100},
        {"maximum_temperature": 80},
    )
    assert result["maximum_temperature"] == 80.0


def test_cross_family_compare_incomparable() -> None:
    a = AuthorizationEnvelope(family="protocol", operation="draft", allowed_tools=["a"])
    b = AuthorizationEnvelope(family="queue", operation="robot_submit", allowed_tools=["b"])
    assert compare_envelopes(a, b) == "incomparable"
    with pytest.raises(EnvelopeConflictError):
        envelope_intersection(a, b)
