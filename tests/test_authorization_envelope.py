"""Tests for AuthorizationEnvelope partial order (SCOPE 2.0)."""

from __future__ import annotations

import pytest

from scope.authorization_envelope import (
    AuthorizationEnvelope,
    EnvelopeConflictError,
    envelope_contains,
    envelope_difference,
    envelope_from_legacy_scope,
    envelope_intersection,
    envelope_is_narrower,
    intersect_approving_envelopes,
)


def test_same_family_narrowing() -> None:
    outer = AuthorizationEnvelope(
        family="protocol",
        operation="update_active",
        allowed_tools=["protocol_editor.draft_change", "protocol_editor.update_active_protocol"],
        blocked_tools=["robot_queue.submit"],
    )
    inner = AuthorizationEnvelope(
        family="protocol",
        operation="draft",
        allowed_tools=["protocol_editor.draft_change"],
        blocked_tools=["robot_queue.submit", "protocol_editor.update_active_protocol"],
    )
    assert envelope_is_narrower(inner, outer)
    assert envelope_contains(outer, inner)


def test_cross_family_incomparable() -> None:
    a = AuthorizationEnvelope(family="protocol", operation="draft", allowed_tools=["a"])
    b = AuthorizationEnvelope(family="queue", operation="robot_submit", allowed_tools=["b"])
    assert not envelope_is_narrower(a, b)
    with pytest.raises(EnvelopeConflictError) as exc:
        envelope_intersection(a, b)
    assert exc.value.conflict["type"] == "family_mismatch"


def test_intersection_and_difference() -> None:
    a = AuthorizationEnvelope(
        family="protocol",
        operation="draft",
        allowed_tools=["t1", "t2"],
        blocked_tools=["x"],
        target={"protocol_id": "p1"},
    )
    b = AuthorizationEnvelope(
        family="protocol",
        operation="diff_review",
        allowed_tools=["t1", "t3"],
        blocked_tools=["y"],
        target={"protocol_id": "p1"},
    )
    inter = envelope_intersection(a, b)
    assert inter.operation == "draft"
    assert inter.allowed_tools == ["t1"]
    assert set(inter.blocked_tools) == {"x", "y"}
    diff = envelope_difference(a, b)
    assert "t2" in diff["tools_only_in_left"]


def test_legacy_bridge_and_session_intersect() -> None:
    e1 = envelope_from_legacy_scope(
        "protocol_draft", allowed_tools=["protocol_editor.draft_change"]
    )
    e2 = envelope_from_legacy_scope(
        "protocol_diff_review", allowed_tools=["protocol_editor.draft_change"]
    )
    resolved = intersect_approving_envelopes([e1, e2])
    assert resolved.family == "protocol"
    assert resolved.operation == "draft"
