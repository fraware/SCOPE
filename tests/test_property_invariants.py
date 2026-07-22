"""Property-based / fuzz coverage for SCOPE 2.0 critical invariants."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from scope.authorization_envelope import (
    CAPABILITY_FAMILIES,
    FAMILY_OPERATIONS,
    LEGACY_SCOPE_TO_CAPABILITY,
    AuthorizationEnvelope,
    EnvelopeConflictError,
    envelope_contains,
    envelope_from_legacy_scope,
    envelope_intersection,
)
from scope.errors import ExpirationError, ScopeValidationError
from scope.expiration import check_expiration
from scope.hash import attach_hash, verify_hash
from scope.identity import _parse_jwt_unverified
from scope.integration_versions import AKTA_REVIEW_CONTRACT_VERSION
from scope.policy import PolicyStore
from scope.policy_validation import validate_policy_bundle
from scope.review_workflow import validate_transition
from scope.scopes import validate_scope
from scope.sqlite_ledger import SqliteScopeLedger

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"


@st.composite
def envelopes(draw):
    family = draw(st.sampled_from(sorted(CAPABILITY_FAMILIES)))
    operation = draw(st.sampled_from(FAMILY_OPERATIONS[family]))
    tools = draw(
        st.lists(st.sampled_from(["t1", "t2", "t3", "t4"]), min_size=0, max_size=4, unique=True)
    )
    blocked = draw(
        st.lists(st.sampled_from(["b1", "b2", "b3", "t1"]), min_size=0, max_size=3, unique=True)
    )
    return AuthorizationEnvelope(
        family=family,
        operation=operation,
        allowed_tools=tools,
        blocked_tools=[b for b in blocked if b not in tools],
    )


@given(envelopes())
@settings(max_examples=80, deadline=None)
def test_envelope_reflexive_contains(env: AuthorizationEnvelope) -> None:
    assert envelope_contains(env, env)


@given(envelopes(), envelopes())
@settings(max_examples=100, deadline=None)
def test_envelope_intersection_narrows_or_conflicts(
    a: AuthorizationEnvelope, b: AuthorizationEnvelope
) -> None:
    if a.family != b.family:
        with pytest.raises(EnvelopeConflictError):
            envelope_intersection(a, b)
        return
    inter = envelope_intersection(a, b)
    assert set(inter.allowed_tools).issubset(set(a.allowed_tools))
    assert set(inter.allowed_tools).issubset(set(b.allowed_tools))
    assert set(a.blocked_tools).issubset(set(inter.blocked_tools))
    assert set(b.blocked_tools).issubset(set(inter.blocked_tools))


@given(st.sampled_from(sorted(LEGACY_SCOPE_TO_CAPABILITY)))
@settings(max_examples=40, deadline=None)
def test_legacy_scope_bridge_roundtrip(scope: str) -> None:
    policy = PolicyStore.from_dir(POLICY)
    validate_scope(scope, policy)
    env = envelope_from_legacy_scope(scope, allowed_tools=["protocol_editor.draft_change"])
    assert env.family
    assert isinstance(env.allowed_tools, list)


@given(
    st.dictionaries(
        st.sampled_from(["event_id", "event_type", "tenant_id", "payload"]),
        st.one_of(st.text(min_size=1, max_size=12), st.integers(0, 100)),
        min_size=2,
        max_size=4,
    )
)
@settings(max_examples=50, deadline=None)
def test_hash_attach_verify_roundtrip(payload: dict) -> None:
    hashed = attach_hash(dict(payload), "event_hash")
    assert verify_hash(hashed, "event_hash")
    mutated = dict(hashed)
    mutated["event_type"] = "mutated"
    assert not verify_hash(mutated, "event_hash")


def test_policy_bundle_loads_and_validates() -> None:
    validate_policy_bundle(POLICY, fail_closed=True)


@given(
    st.sampled_from(["open", "assigned", "in_review", "needs_information", "escalated"]),
)
@settings(max_examples=20, deadline=None)
def test_queue_forbidden_grant_jumps(status: str) -> None:
    with pytest.raises(ScopeValidationError):
        validate_transition(status, "granted")


@given(st.booleans())
@settings(max_examples=10, deadline=None)
def test_expiration_absolute_boundary(past: bool) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    expires = now + timedelta(minutes=(-5 if past else 5))
    grant = {
        "authorization": {"approved_scope": "protocol_draft"},
        "expiration": {
            "absolute_expiration": expires.isoformat().replace("+00:00", "Z"),
            "expires_after": [],
        },
        "provenance": {"scope_policy_version": "scope-core-v1.0"},
    }
    ctx = {
        "scope_policy_version": "scope-core-v1.0",
        "current_time": now.isoformat().replace("+00:00", "Z"),
    }
    if past:
        with pytest.raises(ExpirationError):
            check_expiration(grant, ctx)
    else:
        check_expiration(grant, ctx)


@given(st.text(min_size=0, max_size=40))
@settings(max_examples=40, deadline=None)
def test_jwt_parse_rejects_garbage(token: str) -> None:
    if token.count(".") != 2:
        raised = False
        try:
            _parse_jwt_unverified(token)
        except Exception:
            raised = True
        assert raised
    else:
        try:
            _parse_jwt_unverified(token)
        except Exception:
            pass


def test_grant_schema_session_provenance_conditional() -> None:
    """Session-sourced grants require provenance fields (schema if/then)."""
    import jsonschema

    schema = json.loads((ROOT / "schemas" / "scope_grant.schema.json").read_text(encoding="utf-8"))
    incomplete = {
        "grant_id": "SCOPE-GRANT-00000000000000000000000000000000",
        "grant_version": "2.0.0",
        "issued_at": "2026-01-01T00:00:00Z",
        "source": {"session_id": "SCOPE-SESS-00000000000000000000000000000000"},
        "authorization": {
            "approved_scope": "protocol_draft",
            "allowed_tools": [],
            "blocked_tools": [],
            "approved_actions": [],
        },
        "expiration": {"expires_after": []},
        "provenance": {},
        "grant_hash": "sha256:" + ("a" * 64),
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=incomplete, schema=schema)


def test_contract_version_negotiation_constant() -> None:
    from scope._version import __version__

    assert __version__.startswith("2.")
    assert AKTA_REVIEW_CONTRACT_VERSION.startswith("scope-akta-review-")


def test_sqlite_ledger_replay_chain(tmp_path: Path) -> None:
    path = tmp_path / "ledger.sqlite"
    ledger = SqliteScopeLedger(path, tenant_id="t1")
    e1 = ledger.append("packet_created", packet_id="p1")
    e2 = ledger.append("decision_recorded", packet_id="p1", decision_id="d1")
    assert e2["previous_event_hash"] == e1["event_hash"]
    assert len(ledger.events()) == 2
    ledger.close()
    replayed = SqliteScopeLedger(path, tenant_id="t1")
    assert len(replayed.events()) == 2
    replayed.close()
