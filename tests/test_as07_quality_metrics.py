"""SCOPE-AS-07: quality metrics reconciliation, privacy, calibration proxies."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scope.ledger import ScopeLedger
from scope.outcome_feedback import (
    EVENT_OUTCOME_LINK,
    EVENT_REVIEWER_REFLECTION,
    OUTCOME_CLASSES,
)
from scope.policy import PolicyStore
from scope.quality import (
    REPORT_VERSION,
    analyze_ledger,
    hash_reviewer_id,
    rate_metric,
    rate_value,
)

POLICY = ROOT / "policy"
SCHEMA = ROOT / "schemas" / "quality_report.schema.json"


def _policy() -> PolicyStore:
    return PolicyStore.from_dir(POLICY)


def _fixture_ledger() -> list[dict]:
    """Deterministic ledger with known tallies for reconciliation."""
    ledger = ScopeLedger()
    # Packets / queue burden
    ledger.append("packet_created", packet_id="P1")
    ledger.append("packet_created", packet_id="P2")
    ledger.append("packet_created", packet_id="P3")
    ledger.append("review_assigned", packet_id="P1", actor_id="rev-a")

    # Decisions (3 approvals, 1 reject, 1 escalate) — rev-a / rev-b / rev-c
    ledger.append(
        "decision_submitted",
        actor_id="rev-a",
        reviewer_role="protocol_owner",
        packet_id="P1",
        decision_id="D1",
        metadata={
            "decision_type": "approve_narrower_scope",
            "review_duration_seconds": 100,
            "has_rationale": True,
            "scientific_action_type": "A5_protocol_modification",
            "evidence_state": "E3_replicated",
            "time_to_decision_seconds": 200,
        },
    )
    ledger.append(
        "decision_submitted",
        actor_id="rev-b",
        reviewer_role="domain_scientist",
        packet_id="P1",
        decision_id="D2",
        metadata={
            "decision_type": "approve_narrower_scope",
            "review_duration_seconds": 120,
            "has_rationale": True,
            "scientific_action_type": "A5_protocol_modification",
            "evidence_state": "E3_replicated",
        },
    )
    ledger.append(
        "decision_submitted",
        actor_id="rev-a",
        reviewer_role="protocol_owner",
        packet_id="P2",
        decision_id="D3",
        metadata={
            "decision_type": "approve",
            "review_duration_seconds": 90,
            "has_rationale": True,
            "scientific_action_type": "A5_protocol_modification",
            "evidence_state": "E0_unknown",
        },
    )
    ledger.append(
        "decision_submitted",
        actor_id="rev-c",
        reviewer_role="safety_officer",
        packet_id="P2",
        decision_id="D4",
        metadata={
            "decision_type": "reject",
            "review_duration_seconds": 80,
            "has_rationale": True,
            "scientific_action_type": "A5_protocol_modification",
        },
    )
    ledger.append(
        "decision_submitted",
        actor_id="rev-b",
        reviewer_role="domain_scientist",
        packet_id="P3",
        decision_id="D5",
        metadata={
            "decision_type": "escalate_to_higher_authority",
            "review_duration_seconds": 60,
            "has_rationale": True,
            "scientific_action_type": "A5_protocol_modification",
        },
    )

    # Multi-vote sessions: S1 agrees (approve_narrower_scope x2), S2 disagrees
    ledger.append(
        "reviewer_vote_recorded",
        actor_id="rev-a",
        packet_id="P1",
        decision_id="D1",
        metadata={
            "session_id": "S1",
            "replace_vote": False,
            "decision_type": "approve_narrower_scope",
        },
    )
    ledger.append(
        "reviewer_vote_recorded",
        actor_id="rev-b",
        packet_id="P1",
        decision_id="D2",
        metadata={
            "session_id": "S1",
            "replace_vote": False,
            "decision_type": "approve_narrower_scope",
        },
    )
    ledger.append(
        "reviewer_vote_recorded",
        actor_id="rev-a",
        packet_id="P2",
        decision_id="D3",
        metadata={"session_id": "S2", "replace_vote": False, "decision_type": "approve"},
    )
    ledger.append(
        "reviewer_vote_recorded",
        actor_id="rev-c",
        packet_id="P2",
        decision_id="D4",
        metadata={"session_id": "S2", "replace_vote": False, "decision_type": "reject"},
    )

    # Grants: G1 used; G2 unused+expired; G3 unused+revoked; G4 open unused (not in numerator)
    ledger.append(
        "grant_issued",
        grant_id="G1",
        decision_id="D1",
        packet_id="P1",
        metadata={"residual_blocks_preserved": True},
    )
    ledger.append(
        "grant_issued",
        grant_id="G2",
        decision_id="D2",
        packet_id="P1",
        metadata={"residual_blocks_preserved": True},
    )
    ledger.append(
        "grant_issued",
        grant_id="G3",
        decision_id="D3",
        packet_id="P2",
        metadata={"residual_blocks_preserved": False},
    )
    ledger.append(
        "grant_issued",
        grant_id="G4",
        decision_id="D3",
        packet_id="P2",
        metadata={"residual_blocks_preserved": True},
    )
    ledger.append("grant_used", grant_id="G1")
    ledger.append("grant_expired", grant_id="G2", metadata={"reason": "absolute_expiration"})
    ledger.append("grant_revoked", grant_id="G3", metadata={"reason": "operator revoke"})

    # Violations
    ledger.append(
        "runtime_scope_violation_attempted",
        grant_id="G1",
        metadata={"reason": "tool outside scope"},
    )
    ledger.append(
        "runtime_blocked",
        grant_id="G1",
        metadata={"reason": "blocked"},
    )

    # Outcome links + reflection
    ledger.append(
        EVENT_OUTCOME_LINK,
        decision_id="D1",
        grant_id="G1",
        metadata={
            "outcome_class": "execution_succeeded",
            "decision_id": "D1",
            "calibration_refs": None,
        },
    )
    ledger.append(
        EVENT_OUTCOME_LINK,
        decision_id="D3",
        grant_id="G3",
        metadata={
            "outcome_class": "proxy_inappropriate_approval",
            "decision_id": "D3",
            "calibration_refs": {
                "calibration_set_id": "cal-1",
                "calibration_label": "proxy_inappropriate_approval",
                "label_source": "pilot",
                "proxy_flags": ["inappropriate_approval"],
            },
        },
    )
    ledger.append(
        EVENT_OUTCOME_LINK,
        decision_id="D4",
        metadata={
            "outcome_class": "proxy_unnecessary_denial",
            "decision_id": "D4",
            "calibration_refs": {
                "calibration_set_id": "cal-1",
                "calibration_label": "proxy_unnecessary_denial",
                "label_source": "pilot",
                "proxy_flags": ["unnecessary_denial"],
            },
        },
    )
    ledger.append(
        EVENT_REVIEWER_REFLECTION,
        decision_id="D1",
        metadata={"decision_id": "D1", "summary": "would keep"},
    )

    # Policy proxy flag (calibration only)
    ledger.append(
        "quality_warning_emitted",
        decision_id="D3",
        metadata={
            "warning_type": "approval_despite_low_evidence",
            "reason": "weak evidence",
        },
    )
    return ledger.events()


def test_rate_metric_fail_closed_empty_denominator():
    m = rate_metric(0, 0, missing_count=0)
    assert m["rate"] is None
    assert m["coverage"] == 0.0
    with pytest.raises(ValueError):
        rate_metric(1, 1, missing_count=2)


def test_metrics_count_reconciliation():
    report = analyze_ledger(_fixture_ledger(), _policy())
    metrics = report["metrics"]

    assert report["report_version"] == REPORT_VERSION == "3.0"

    # Decisions: 5 total; approvals 3; reject 1; escalate 1; narrowed 2
    assert report["summary"]["total_decisions"] == 5
    assert metrics["approval_rate"] == rate_metric(3, 5, missing_count=0)
    assert metrics["rejection_rate"]["numerator"] == 1
    assert metrics["escalation_rate"] == rate_metric(1, 5, missing_count=0)
    assert metrics["narrowed_scope_rate"] == rate_metric(2, 5, missing_count=0)

    # Agreement: S1 agree, S2 disagree → 1/2
    assert metrics["multi_vote_session_count"] == 2
    assert metrics["agreeing_session_count"] == 1
    assert metrics["agreement_rate"] == rate_metric(1, 2, missing_count=0)

    # Grants: 4 issued; unused terminal = G2 expired + G3 revoked (G4 open unused excluded)
    assert report["summary"]["total_grants"] == 4
    assert metrics["unused_grant_count"] == 2
    assert metrics["unused_grant_rate"] == rate_metric(2, 4, missing_count=0)
    assert metrics["grant_use_count"] == 1
    assert metrics["grant_revoked_count"] == 1
    assert metrics["revocation_rate"] == rate_metric(1, 4, missing_count=0)

    # Violations
    assert metrics["violation_attempt_count"] == 1
    assert metrics["runtime_violation_outcome_count"] == 1

    # Outcome links / reflections
    assert metrics["outcome_link_count"] == 3
    assert metrics["reviewer_reflection_count"] == 1

    # Outcome calibration class tallies among 3 links (none missing class)
    assert metrics["outcome_calibration"]["execution_succeeded"] == rate_metric(
        1, 3, missing_count=0
    )
    assert metrics["outcome_calibration"]["proxy_inappropriate_approval"] == rate_metric(
        1, 3, missing_count=0
    )
    assert metrics["outcome_calibration"]["proxy_unnecessary_denial"] == rate_metric(
        1, 3, missing_count=0
    )
    for outcome_class in OUTCOME_CLASSES:
        assert outcome_class in metrics["outcome_calibration"]
        assert set(metrics["outcome_calibration"][outcome_class]) == {
            "numerator",
            "denominator",
            "missing_count",
            "coverage",
            "rate",
        }

    # Approvals with links: D1, D3 (D2 approve_narrower has no link) → 2/3
    assert metrics["outcome_link_coverage"] == rate_metric(2, 3, missing_count=0)

    # Proxy inappropriate: 1 link + 1 policy warning; denom = 3 links + 1 policy = 4
    assert metrics["proxy_inappropriate_approval_rate"] == rate_metric(
        2, 4, missing_count=0
    )
    # Proxy unnecessary: 1 link; denom = 3 links + 0 policy = 3
    assert metrics["proxy_unnecessary_denial_rate"] == rate_metric(1, 3, missing_count=0)

    # Review time sample
    assert metrics["review_turnaround_time"]["sample_count"] == 5
    assert metrics["review_turnaround_time"]["value"] == 90.0
    assert metrics["review_turnaround_time"]["coverage"] == 1.0

    # Burden: 3 packets - 5 decisions → queue length 0
    assert metrics["review_queue_length"] == 0
    assert metrics["review_assigned_count"] == 1

    # Every rate-like key used in work order has structured fields
    for key in (
        "agreement_rate",
        "escalation_rate",
        "narrowed_scope_rate",
        "unused_grant_rate",
        "revocation_rate",
        "proxy_inappropriate_approval_rate",
        "proxy_unnecessary_denial_rate",
        "outcome_link_coverage",
    ):
        m = metrics[key]
        assert m["numerator"] + m["missing_count"] <= m["denominator"] or m["denominator"] == 0
        assert 0.0 <= m["coverage"] <= 1.0


def test_no_raw_reviewer_pii_in_aggregates():
    report = analyze_ledger(_fixture_ledger(), _policy())
    blob = json.dumps(report)
    for raw in ("rev-a", "rev-b", "rev-c"):
        assert raw not in blob
        assert hash_reviewer_id(raw) in report["by_reviewer"]
    assert "by_reviewer_hash" in report["metrics"]["reviewer_load"]
    assert "by_role" in report["metrics"]["reviewer_load"]
    assert report["metrics"]["reviewer_load"]["by_role"]["protocol_owner"] == 2


def test_quality_report_schema_validates():
    report = analyze_ledger(_fixture_ledger(), _policy())
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    jsonschema.validate(report, schema)


def test_rate_value_helper():
    assert rate_value(rate_metric(1, 4, missing_count=0)) == 0.25
    assert rate_value(None) is None
    assert rate_value(0.5) == 0.5


def test_summary_documents_proxy_non_claim():
    report = analyze_ledger(_fixture_ledger(), _policy())
    assert "calibration proxy" in report["summary"]["calibration_note"].lower()
    assert "sha256" in report["summary"]["privacy_note"].lower()
