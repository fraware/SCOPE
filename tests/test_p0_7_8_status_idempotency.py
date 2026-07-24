"""SCOPE 2.2 P0-7 status semantics and P0-8 consume idempotency domain."""

from __future__ import annotations

from pathlib import Path

from scope import ScopeEngine
from scope.grant_finalizer import thaw_grant
from scope.grant_runtime import RuntimeActionContext
from scope.sqlite_ledger import SCHEMA_VERSION, SqliteScopeLedger

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"
EX = ROOT / "examples" / "protocol_change_review"


def _issue(tmp_path: Path, *, tenant: str = "lab-a") -> tuple[ScopeEngine, dict, RuntimeActionContext]:
    db = tmp_path / "p07.sqlite"
    ledger = SqliteScopeLedger(db, tenant_id=tenant)
    engine = ScopeEngine.from_policy_dir(POLICY, ledger=ledger, tenant_id=tenant)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "protocol_draft",
            "rationale": "ok",
        },
    )
    grant = engine.issue_grant(packet, decision)
    env = grant["authorization"]["authorization_envelope"]
    action = RuntimeActionContext(
        requested_tool=env["allowed_tools"][0],
        family=env["family"],
        operation=env["operation"],
        target=dict(env.get("target") or {}),
        environment=dict(env.get("environment") or {}),
        responsibility_level=env.get("responsibility_ceiling"),
        item_count=1,
        protocol_version=packet["scientific_context"].get("protocol_version"),
        evidence_state=packet["scientific_context"].get("evidence_state"),
    )
    return engine, grant, action


def _persist_bounded_grant(engine: ScopeEngine, grant: dict, maximum_uses: int) -> dict:
    """Mutate cardinality on the persisted grant artifact for multi-use tests."""
    import json

    grant = thaw_grant(dict(grant))
    auth = dict(grant.get("authorization") or {})
    env = dict(auth.get("authorization_envelope") or {})
    env["cardinality"] = {"mode": "bounded", "maximum_uses": maximum_uses}
    auth["authorization_envelope"] = env
    grant["authorization"] = auth
    grant["constraints"] = {**(grant.get("constraints") or {}), "single_use": False}
    # Drop issuer signature so re-hashed body remains usable in non-production tests.
    for key in ("grant_signature", "signed_payload_hash", "signature_algorithm"):
        grant.pop(key, None)
    from scope.hash import attach_hash

    grant.pop("grant_hash", None)
    grant = attach_hash(grant, "grant_hash")
    engine.ledger._conn.execute(
        "UPDATE auth_artifacts SET artifact_json = ? "
        "WHERE artifact_id = ? AND artifact_type = 'grant'",
        (json.dumps(grant, sort_keys=True), grant["grant_id"]),
    )
    engine.ledger._conn.commit()
    return grant


def test_schema_version_includes_action_hash(tmp_path: Path) -> None:
    ledger = SqliteScopeLedger(tmp_path / "v3.sqlite")
    assert SCHEMA_VERSION == 3
    cols = {
        r["name"] for r in ledger._conn.execute("PRAGMA table_info(ledger_events)").fetchall()
    }
    assert "grant_id" in cols
    assert "action_hash" in cols
    ledger.close()


def test_single_use_status_exhausted(tmp_path: Path) -> None:
    engine, grant, action = _issue(tmp_path)
    grant = _persist_bounded_grant(engine, grant, maximum_uses=1)
    result = engine.authorize_and_consume(grant["grant_id"], action, "use-1")
    assert result.allowed and result.consumed
    status = engine.grant_status(grant["grant_id"])
    assert status["status"] == "exhausted"
    assert status["use_count"] == 1
    assert status["maximum_uses"] == 1
    assert status["remaining_uses"] == 0
    assert status["cardinality_remaining"] == 0
    assert status["last_use_event_id"] == result.event_id
    assert status["last_use_sequence"] is not None


def test_multi_use_stays_active_until_last(tmp_path: Path) -> None:
    engine, grant, action = _issue(tmp_path)
    grant = _persist_bounded_grant(engine, grant, maximum_uses=3)

    first = engine.authorize_and_consume(grant["grant_id"], action, "m-1")
    assert first.allowed
    status = engine.grant_status(grant["grant_id"])
    assert status["status"] == "active"
    assert status["use_count"] == 1
    assert status["remaining_uses"] == 2

    second = engine.authorize_and_consume(grant["grant_id"], action, "m-2")
    assert second.allowed
    status = engine.grant_status(grant["grant_id"])
    assert status["status"] == "active"
    assert status["use_count"] == 2
    assert status["remaining_uses"] == 1

    third = engine.authorize_and_consume(grant["grant_id"], action, "m-3")
    assert third.allowed
    status = engine.grant_status(grant["grant_id"])
    assert status["status"] == "exhausted"
    assert status["use_count"] == 3
    assert status["remaining_uses"] == 0


def test_idempotency_replay_same_action(tmp_path: Path) -> None:
    engine, grant, action = _issue(tmp_path)
    first = engine.authorize_and_consume(grant["grant_id"], action, "same-key")
    second = engine.authorize_and_consume(grant["grant_id"], action, "same-key")
    assert first.allowed and second.allowed
    assert second.idempotent_replay is True
    assert first.event_id == second.event_id
    assert engine.ledger.grant_use_count(grant["grant_id"]) == 1
    events = [
        e
        for e in engine.ledger.events_for_grant(grant["grant_id"])
        if e.get("event_type") == "grant_used"
    ]
    assert events[0].get("action_hash")
    assert (events[0].get("metadata") or {}).get("action_hash")


def test_idempotency_conflict_different_action(tmp_path: Path) -> None:
    engine, grant, action = _issue(tmp_path)
    assert engine.authorize_and_consume(grant["grant_id"], action, "conflict-key").allowed
    other = RuntimeActionContext(
        requested_tool=action.requested_tool,
        family=action.family,
        operation=action.operation,
        target=dict(action.target),
        environment=dict(action.environment),
        responsibility_level=action.responsibility_level,
        item_count=action.item_count,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
        model_version="conflict-probe-v2",  # unbound field → distinct action_hash
    )
    conflicted = engine.authorize_and_consume(grant["grant_id"], other, "conflict-key")
    assert conflicted.allowed is False
    assert conflicted.code == "idempotency_conflict"
    assert engine.ledger.grant_use_count(grant["grant_id"]) == 1


def test_idempotency_cross_grant_independence(tmp_path: Path) -> None:
    engine_a, grant_a, action_a = _issue(tmp_path / "a", tenant="lab-a")
    # Second grant on same tenant/ledger so keys share tenant_id.
    packet = engine_a.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine_a.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "protocol_draft",
            "rationale": "second",
        },
    )
    grant_b = engine_a.issue_grant(packet, decision)
    env = grant_b["authorization"]["authorization_envelope"]
    action_b = RuntimeActionContext(
        requested_tool=env["allowed_tools"][0],
        family=env["family"],
        operation=env["operation"],
        target=dict(env.get("target") or {}),
        environment=dict(env.get("environment") or {}),
        responsibility_level=env.get("responsibility_ceiling"),
        item_count=1,
        protocol_version=packet["scientific_context"].get("protocol_version"),
        evidence_state=packet["scientific_context"].get("evidence_state"),
    )
    shared_key = "shared-across-grants"
    a = engine_a.authorize_and_consume(grant_a["grant_id"], action_a, shared_key)
    b = engine_a.authorize_and_consume(grant_b["grant_id"], action_b, shared_key)
    assert a.allowed and b.allowed
    assert a.idempotent_replay is False
    assert b.idempotent_replay is False
    assert a.event_id != b.event_id
    assert engine_a.ledger.grant_use_count(grant_a["grant_id"]) == 1
    assert engine_a.ledger.grant_use_count(grant_b["grant_id"]) == 1


def test_failed_preflight_does_not_reserve_idempotency_key(tmp_path: Path) -> None:
    engine, grant, action = _issue(tmp_path)
    bad = RuntimeActionContext(
        requested_tool=action.requested_tool,
        family=action.family,
        operation="update_active",
        target=dict(action.target),
        environment=dict(action.environment),
        responsibility_level=action.responsibility_level,
        protocol_version=action.protocol_version,
        evidence_state=action.evidence_state,
    )
    denied = engine.authorize_and_consume(grant["grant_id"], bad, "preflight-key")
    assert denied.allowed is False
    assert engine.ledger.grant_use_count(grant["grant_id"]) == 0
    # Same key with a valid action must still succeed (key was never reserved).
    ok = engine.authorize_and_consume(grant["grant_id"], action, "preflight-key")
    assert ok.allowed and ok.consumed
    assert ok.idempotent_replay is False


def test_jsonl_ledger_status_and_idempotency(tmp_path: Path) -> None:
    from scope.ledger import ScopeLedger

    ledger = ScopeLedger(tmp_path / "events.jsonl")
    r1 = ledger.try_consume_grant_use(
        "g1", max_uses=2, idempotency_key="k1", action_hash="sha256:aaa"
    )
    assert r1["consumed"] and r1["uses"] == 1
    status = ledger.grant_status("g1", maximum_uses=2)
    assert status["status"] == "active"
    assert status["use_count"] == 1

    conflict = ledger.try_consume_grant_use(
        "g1", max_uses=2, idempotency_key="k1", action_hash="sha256:bbb"
    )
    assert conflict["code"] == "idempotency_conflict"

    r2 = ledger.try_consume_grant_use(
        "g1", max_uses=2, idempotency_key="k2", action_hash="sha256:ccc"
    )
    assert r2["consumed"]
    status = ledger.grant_status("g1", maximum_uses=2)
    assert status["status"] == "exhausted"

    # Cross-grant independence on JSONL.
    other = ledger.try_consume_grant_use(
        "g2", max_uses=1, idempotency_key="k1", action_hash="sha256:ddd"
    )
    assert other["consumed"] and not other.get("idempotent_replay")
