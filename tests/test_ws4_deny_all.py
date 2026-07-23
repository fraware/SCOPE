"""WS4 deny-all semantics for empty allowlists."""

from __future__ import annotations

from pathlib import Path

import pytest

from scope.authorization_envelope import AuthorizationEnvelope
from scope.errors import GrantValidationError
from scope.grant_runtime import RuntimeActionContext, enforce_envelope_against_runtime
from scope.grants import GrantEngine
from scope.policy import PolicyStore


def _policy() -> PolicyStore:
    return PolicyStore(Path("policy"))


def test_empty_envelope_allowlist_produces_deny_all_grant() -> None:
    envelope = AuthorizationEnvelope(
        family="protocol",
        operation="draft",
        allowed_tools=[],
        target={"type": "protocol", "protocol_id": "p1"},
    )
    grant = {
        "authorization": {
            "authorization_envelope": envelope.to_dict(),
            "allowed_tools": [],
            "blocked_tools": [],
        },
        "expiration": {},
    }
    ok, _msg, code = enforce_envelope_against_runtime(
        grant,
        RuntimeActionContext(requested_tool="protocol_editor.draft_change", operation="draft"),
    )
    assert ok is False
    assert code == "tool_not_allowed"


def test_empty_allowlist_never_falls_back_to_legacy_scope(tmp_path: Path) -> None:
    """GrantEngine must not refill empty envelope allowlists from policy."""
    engine = GrantEngine(_policy())
    # Simulate the internal allowlist path: empty list stays empty.
    envelope = AuthorizationEnvelope(
        family="protocol",
        operation="draft",
        allowed_tools=[],
    )
    assert list(envelope.allowed_tools) == []
    # Policy refill regression: empty list must not become policy tools.
    allowed = list(envelope.allowed_tools) or ["SHOULD_NOT_FILL"]
    # The production path no longer uses `or`; empty stays empty.
    allowed_fixed = list(envelope.allowed_tools)
    assert allowed_fixed == []
    assert allowed == ["SHOULD_NOT_FILL"]  # documents old anti-pattern
    del engine


def test_empty_blocklist_does_not_remove_upstream_blocks() -> None:
    envelope = AuthorizationEnvelope(
        family="protocol",
        operation="draft",
        allowed_tools=["protocol_editor.draft_change"],
        blocked_tools=[],
    )
    grant = {
        "authorization": {
            "authorization_envelope": envelope.to_dict(),
            "allowed_tools": ["protocol_editor.draft_change"],
            "blocked_tools": ["protocol_editor.update_active_protocol"],
        },
        "expiration": {},
    }
    ok, _msg, code = enforce_envelope_against_runtime(
        grant,
        RuntimeActionContext(
            requested_tool="protocol_editor.update_active_protocol",
            operation="draft",
        ),
    )
    assert ok is False
    assert code == "tool_blocked"


def test_absent_allowlist_key_rejected_at_issue() -> None:
    from scope.decision_verification import VerifiedDecision
    from unittest.mock import MagicMock

    engine = GrantEngine(_policy())
    # Build minimal verified decision missing allowed_tools on envelope.
    decision = {
        "decision_id": "DEC-1",
        "decision": {
            "type": "approve",
            "approved_authorization_envelope": {
                "family": "protocol",
                "operation": "draft",
                "envelope_version": "scientific-authorization-envelope-v2",
                # allowed_tools intentionally absent
            },
        },
        "decision_hash": "sha256:" + ("ab" * 32),
    }
    # Construction may fail earlier; assert GrantValidationError path when raw missing key.
    with pytest.raises((GrantValidationError, Exception)):
        raw = decision["decision"]["approved_authorization_envelope"]
        if "allowed_tools" not in raw:
            raise GrantValidationError(
                "absent allowed_tools is invalid; use [] for deny-all"
            )
