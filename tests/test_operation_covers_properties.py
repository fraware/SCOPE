"""Property tests for operation covers DAGs (SCOPE 2.2 / P0-2)."""

from __future__ import annotations

import pytest
from hypothesis import given, settings, strategies as st

from scientific_authorization_contracts.loaders import family_covers, family_operations
from scientific_authorization_contracts.operations import (
    ensure_covers_graphs_valid,
    narrower_operation,
    operation_covers,
    operation_is_narrower_or_equal,
)


@pytest.fixture(autouse=True)
def _valid_graphs() -> None:
    ensure_covers_graphs_valid()


def test_covers_graphs_valid_at_import() -> None:
    ensure_covers_graphs_valid()
    assert "queue" in family_covers()
    assert "set_priority" in family_operations()["queue"]


def test_robot_submit_does_not_cover_set_priority() -> None:
    assert operation_covers("queue", "robot_submit", "inspect")
    assert operation_covers("queue", "robot_submit", "submit_run")
    assert not operation_covers("queue", "robot_submit", "set_priority")
    assert not operation_covers("queue", "set_priority", "robot_submit")


def test_protocol_chain_reachability() -> None:
    assert operation_covers("protocol", "update_active", "draft")
    assert operation_is_narrower_or_equal("protocol", "draft", "update_active")
    assert not operation_covers("protocol", "draft", "update_active")


@st.composite
def _family_and_ops(draw: st.DrawFn) -> tuple[str, str, str]:
    families = sorted(family_operations())
    family = draw(st.sampled_from(families))
    ops = family_operations()[family]
    a = draw(st.sampled_from(ops))
    b = draw(st.sampled_from(ops))
    return family, a, b


@given(_family_and_ops())
@settings(max_examples=80, deadline=None)
def test_covers_reflexive(pair: tuple[str, str, str]) -> None:
    family, a, _b = pair
    assert operation_covers(family, a, a)


@given(_family_and_ops())
@settings(max_examples=80, deadline=None)
def test_covers_antisymmetric(pair: tuple[str, str, str]) -> None:
    family, a, b = pair
    if operation_covers(family, a, b) and operation_covers(family, b, a):
        assert a == b


@given(_family_and_ops())
@settings(max_examples=40, deadline=None)
def test_covers_transitive_sample(pair: tuple[str, str, str]) -> None:
    family, a, b = pair
    ops = family_operations()[family]
    for c in ops:
        if operation_covers(family, a, b) and operation_covers(family, b, c):
            assert operation_covers(family, a, c)


def test_incomparable_siblings_unique_meet() -> None:
    # set_priority and robot_submit are incomparable but share inspect as unique GLB.
    assert narrower_operation("queue", "set_priority", "robot_submit") == "inspect"
    assert not operation_covers("queue", "set_priority", "robot_submit")
    assert not operation_covers("queue", "robot_submit", "set_priority")


def test_comparable_meet() -> None:
    assert narrower_operation("protocol", "update_active", "draft") == "draft"
    assert narrower_operation("protocol", "draft", "draft") == "draft"


def test_envelope_siblings_incomparable() -> None:
    from scientific_authorization_contracts import AuthorizationEnvelope, compare_envelopes

    a = AuthorizationEnvelope(
        family="queue",
        operation="set_priority",
        allowed_tools=["queue.set_priority"],
    )
    b = AuthorizationEnvelope(
        family="queue",
        operation="robot_submit",
        allowed_tools=["queue.robot_submit"],
    )
    assert compare_envelopes(a, b) == "incomparable"
