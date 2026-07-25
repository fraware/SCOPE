"""SCOPE-AS-06: append-only outcome links and reviewer reflections."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scope import ScopeEngine
from scope.errors import DecisionValidationError, OutcomeFeedbackError
from scope.grant_finalizer import thaw_grant
from scope.hash import attach_hash, verify_hash
from scope.outcome_feedback import (
    EVENT_OUTCOME_LINK,
    EVENT_REVIEWER_REFLECTION,
    build_outcome_link,
    freeze_decision,
    iter_outcome_link_events,
    reject_decision_mutation_after_outcome,
    thaw_decision,
)
from scope.packet_finalizer import thaw_packet
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger
from tests.grant_hardening_helpers import (
    DEFAULT_TENANT,
    institutional_approval,
)
from tests.independence_helpers import independence_reviewer

EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"
SCHEMAS = ROOT / "schemas"
FIXTURES = ROOT / "tests" / "fixtures" / "outcome_feedback"


def _write_org_rbac(policy_dir: Path, reviewer_id: str = "r1") -> None:
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {
            "genomics_lab": {
                "tenant_id": DEFAULT_TENANT,
                "members": {reviewer_id: {"roles": ["protocol_owner"]}},
            }
        },
        "delegations": [],
        "role_permissions": {
            "protocol_owner": {
                "can_submit_decisions": True,
                "can_vote_in_session": True,
            }
        },
    }
    (policy_dir / "org_rbac.yaml").write_text(yaml.safe_dump(org_rbac), encoding="utf-8")


def _engine(tmp_path: Path) -> tuple[ScopeEngine, Path, Path]:
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    issuer = Ed25519Signer(issuer_key)
    policy_dir = tmp_path / "policy"
    if policy_dir.exists():
        shutil.rmtree(policy_dir)
    shutil.copytree(POLICY, policy_dir)
    signer = Ed25519Signer(key)
    registry = {
        "version": "test-registry-v1",
        "reviewers": {
            "r1": {
                "public_key_ref": signer.public_key_ref(),
                "public_key_file": str(pub),
                "status": "active",
                "identity_assurance_floor": "IAL3",
                "tenant_id": DEFAULT_TENANT,
            }
        },
    }
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    _write_org_rbac(policy_dir)
    engine = ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id=DEFAULT_TENANT,
        ledger=SqliteScopeLedger(tmp_path / "ledger.sqlite", tenant_id=DEFAULT_TENANT),
        issuer_verifier=issuer,
        require_production_deps=False,
    )
    return engine, key, issuer_key


def _issue(engine: ScopeEngine, key: Path, issuer_key: Path):
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet, independence_reviewer("r1"), institutional_approval(engine)
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    grant = thaw_grant(
        engine.issue_grant(packet, signed, issuer_signer=Ed25519Signer(issuer_key))
    )
    return thaw_packet(packet), signed, grant


def test_schemas_validate_fixtures() -> None:
    link_schema = json.loads(
        (SCHEMAS / "scope_outcome_link.schema.json").read_text(encoding="utf-8")
    )
    refl_schema = json.loads(
        (SCHEMAS / "scope_reviewer_reflection.schema.json").read_text(encoding="utf-8")
    )
    valid_link = json.loads(
        (FIXTURES / "valid_outcome_link.json").read_text(encoding="utf-8")
    )
    valid_refl = json.loads(
        (FIXTURES / "valid_reviewer_reflection.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(instance=valid_link, schema=link_schema)
    jsonschema.validate(instance=valid_refl, schema=refl_schema)

    invalid = json.loads(
        (FIXTURES / "invalid_outcome_link_missing_decision_hash.json").read_text(
            encoding="utf-8"
        )
    )
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=invalid, schema=link_schema)


def test_append_outcome_link_and_reflection_ledger_only(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    packet, decision, grant = _issue(engine, key, issuer_key)
    original_hash = decision["decision_hash"]
    original_bytes = json.dumps(thaw_decision(decision), sort_keys=True)

    link = engine.append_outcome_link(
        decision,
        outcome_class="execution_succeeded",
        grant=grant,
        execution_run_id="run-as06-1",
        calibration_refs={
            "calibration_set_id": "pilot-cal-v1",
            "calibration_label": "ok",
            "label_source": "operator",
        },
    )
    assert link["schema_version"] == "scope-outcome-link-v1"
    assert link["action_chain_id"] == packet["action_chain_id"]
    assert link["decision_hash"] == original_hash
    assert link["grant_hash"] == grant["grant_hash"]
    assert link["outcome_hash"].startswith("sha256:")
    assert verify_hash(
        {k: v for k, v in link.items() if not str(k).startswith("_")},
        "outcome_hash",
    )

    # Decision bytes unchanged after append
    assert decision["decision_hash"] == original_hash
    assert json.dumps(thaw_decision(decision), sort_keys=True) == original_bytes

    refl = engine.append_reviewer_reflection(
        decision,
        {
            "summary": "Would approve again.",
            "would_decide_differently": False,
        },
    )
    assert refl["schema_version"] == "scope-reviewer-reflection-v1"
    assert refl["decision_hash"] == original_hash
    assert refl["reflection_hash"].startswith("sha256:")

    events = engine.ledger.events()
    types = [e["event_type"] for e in events]
    assert EVENT_OUTCOME_LINK in types
    assert EVENT_REVIEWER_REFLECTION in types
    link_ev = next(e for e in events if e["event_type"] == EVENT_OUTCOME_LINK)
    assert link_ev["action_chain_id"] == packet["action_chain_id"]
    assert link_ev["metadata"]["outcome_hash"] == link["outcome_hash"]
    assert "_frozen_decision" not in link_ev["metadata"]

    report = engine.quality_report()
    assert report["metrics"]["outcome_link_count"] == 1
    assert report["metrics"]["reviewer_reflection_count"] == 1
    assert len(list(iter_outcome_link_events(events))) == 1


def test_mutate_decision_after_outcome_link_rejected(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    _packet, decision, grant = _issue(engine, key, issuer_key)
    result = engine.append_outcome_link(
        decision,
        outcome_class="execution_partial",
        grant=grant,
        execution_run_id="run-mut-1",
    )
    frozen = result["_frozen_decision"]
    with pytest.raises(TypeError, match="immutable"):
        frozen["decision_id"] = "tampered"

    mutated = thaw_decision(decision)
    mutated["provenance"] = dict(mutated.get("provenance") or {})
    mutated["provenance"]["tamper"] = "yes"
    # Keep stale decision_hash (bytes no longer match)
    with pytest.raises(DecisionValidationError, match="mutat"):
        reject_decision_mutation_after_outcome(mutated, engine.ledger.events())

    with pytest.raises(DecisionValidationError, match="mutat"):
        engine.append_outcome_link(
            mutated,
            outcome_class="execution_failed",
            grant=grant,
        )

    # Re-hashing after mutation produces a different digest — still rejected vs link
    rehashed = attach_hash(mutated, "decision_hash")
    with pytest.raises(DecisionValidationError, match="mismatch|mutat"):
        reject_decision_mutation_after_outcome(rehashed, engine.ledger.events())


def test_outcome_link_mismatched_decision_hash_rejected(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    _packet, decision, grant = _issue(engine, key, issuer_key)
    forged = thaw_decision(decision)
    forged["decision_hash"] = "sha256:" + ("ab" * 32)
    with pytest.raises((DecisionValidationError, OutcomeFeedbackError)):
        build_outcome_link(
            decision=forged,
            grant=grant,
            outcome_class="not_observed",
        )


def test_outcome_link_mismatched_chain_id_rejected(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    _packet, decision, grant = _issue(engine, key, issuer_key)
    from scope.outcome_feedback import validate_outcome_link_bindings

    with pytest.raises(OutcomeFeedbackError, match="action_chain_id mismatch"):
        validate_outcome_link_bindings(
            decision=decision,
            grant=grant,
            action_chain_id="22222222-2222-4222-8222-222222222222",
            decision_hash=decision["decision_hash"],
            grant_hash=grant["grant_hash"],
        )

    # Decision re-bound to a different chain cannot link against the grant chain
    forged = thaw_decision(decision)
    forged["action_chain_id"] = "22222222-2222-4222-8222-222222222222"
    forged = attach_hash(forged, "decision_hash")
    with pytest.raises(OutcomeFeedbackError, match="action_chain_id mismatch"):
        build_outcome_link(
            decision=forged,
            grant=grant,
            outcome_class="not_observed",
        )


def test_scientific_memory_id_empty_fails_closed(tmp_path: Path) -> None:
    engine, key, issuer_key = _engine(tmp_path)
    _packet, decision, grant = _issue(engine, key, issuer_key)
    with pytest.raises(OutcomeFeedbackError, match="scientific_memory_outcome_id"):
        engine.append_outcome_link(
            decision,
            outcome_class="indeterminate",
            grant=grant,
            scientific_memory_outcome_id="   ",
        )


def test_freeze_decision_helper() -> None:
    d = freeze_decision(
        {
            "decision_id": "x",
            "decision_hash": "sha256:" + ("11" * 32),
            "nested": {"a": 1},
        }
    )
    with pytest.raises(TypeError, match="immutable"):
        d["nested"]["a"] = 2  # type: ignore[index]
