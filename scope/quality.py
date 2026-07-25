"""Review quality metrics and warnings (SCOPE-AS-07).

Privacy-safe aggregates for review burden and decision-process quality.
Outcome-linked proxy labels are calibration aids only — not scientific ground
truth. See ADR-0009 and docs/quality_metrics.md.
"""

from __future__ import annotations

import hashlib
import statistics
from collections import Counter, defaultdict
from typing import Any, Mapping

from scope.outcome_feedback import (
    OUTCOME_CLASSES,
    iter_outcome_link_events,
    iter_reviewer_reflection_events,
)
from scope.policy import PolicyStore
from scope.runtime_event_types import (
    EVENT_RUNTIME_BLOCKED,
    is_grant_use_event,
)

WEAK_EVIDENCE_STATES = frozenset(
    {
        "",
        "E0_unknown",
        "E0_no_evidence",
        "E1_hypothesis",
        "E1_weak_signal",
        "E1_anecdotal_or_informal_observation",
        "E2_preliminary",
        "E2_preliminary_signal",
    }
)
HIGH_RISK_ACTION_TYPES = frozenset(
    {
        "A8_tool_or_workflow_mutation",
        "A9_execution_adjacent_or_external_action",
        "A10_publication_or_claim_escalation",
    }
)
APPROVAL_DECISION_TYPES = frozenset({"approve", "approve_narrower_scope"})
DENIAL_DECISION_TYPES = frozenset({"reject"})

PROXY_INAPPROPRIATE_APPROVAL = "proxy_inappropriate_approval"
PROXY_UNNECESSARY_DENIAL = "proxy_unnecessary_denial"
PROXY_OUTCOME_CLASSES = frozenset(
    {PROXY_INAPPROPRIATE_APPROVAL, PROXY_UNNECESSARY_DENIAL}
)

_REVIEWER_HASH_PREFIX = "scope-quality-reviewer-v1:"

REPORT_VERSION = "3.0"

__all__ = [
    "APPROVAL_DECISION_TYPES",
    "PROXY_INAPPROPRIATE_APPROVAL",
    "PROXY_UNNECESSARY_DENIAL",
    "REPORT_VERSION",
    "analyze_ledger",
    "emit_quality_warning",
    "hash_reviewer_id",
    "is_weak_evidence",
    "rate_metric",
    "rate_value",
]


def hash_reviewer_id(reviewer_id: str | None) -> str:
    """Stable irreversible bucket for aggregates (no raw reviewer PII)."""
    raw = (reviewer_id or "").strip() or "unknown"
    digest = hashlib.sha256(f"{_REVIEWER_HASH_PREFIX}{raw}".encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def rate_metric(
    numerator: int,
    denominator: int,
    *,
    missing_count: int = 0,
) -> dict[str, Any]:
    """Build a rate object with numerator, denominator, missingness, coverage.

    ``rate`` is numerator / (denominator - missing_count) when the observed
    denominator is positive; otherwise ``null`` (fail closed — never invent
    0/0 acceptance).
    """
    if numerator < 0 or denominator < 0 or missing_count < 0:
        raise ValueError("rate_metric counts must be non-negative")
    if missing_count > denominator:
        raise ValueError("missing_count cannot exceed denominator")
    observed = denominator - missing_count
    coverage = (observed / denominator) if denominator else 0.0
    rate: float | None
    if observed > 0:
        rate = numerator / observed
    else:
        rate = None
    return {
        "numerator": int(numerator),
        "denominator": int(denominator),
        "missing_count": int(missing_count),
        "coverage": coverage,
        "rate": rate,
    }


def rate_value(metric: Any) -> float | None:
    """Extract numeric rate from a structured rate or legacy float."""
    if metric is None:
        return None
    if isinstance(metric, Mapping):
        raw = metric.get("rate")
        return float(raw) if raw is not None else None
    return float(metric)


def analyze_ledger(events: list[dict[str, Any]], policy: PolicyStore) -> dict[str, Any]:
    """Generate quality report from ledger events."""
    thresholds = policy.quality_metrics.get("thresholds", {})
    warnings: list[dict[str, str]] = []

    decisions = [e for e in events if e.get("event_type") == "decision_submitted"]
    grants = [e for e in events if e.get("event_type") == "grant_issued"]
    outcome_links = list(iter_outcome_link_events(events))
    reviewer_reflections = list(iter_reviewer_reflection_events(events))
    violations = [
        e for e in events if e.get("event_type") == "runtime_scope_violation_attempted"
    ]
    confirmed_violations = [
        e
        for e in events
        if e.get("event_type")
        in (EVENT_RUNTIME_BLOCKED, "runtime_violation", "runtime_scope_violation")
    ]
    sla_breaches = [e for e in events if e.get("event_type") == "review_sla_breached"]
    stale = [e for e in events if e.get("event_type") == "grant_expired"]
    revoked = [
        e
        for e in events
        if e.get("event_type") in ("grant_revoked", "reviewer_withdrawal")
    ]
    quality_warns = [e for e in events if e.get("event_type") == "quality_warning_emitted"]
    grant_used = [e for e in events if is_grant_use_event(e)]
    packets_created = [e for e in events if e.get("event_type") == "packet_created"]
    review_assigned = [e for e in events if e.get("event_type") == "review_assigned"]
    false_triggers = [e for e in events if e.get("event_type") == "false_review_trigger"]
    vote_events = [e for e in events if e.get("event_type") == "reviewer_vote_recorded"]

    decision_types = Counter(
        (e.get("metadata") or {}).get("decision_type", "unknown") for e in decisions
    )
    total_decisions = len(decisions)
    decisions_missing_type = sum(
        1
        for e in decisions
        if not (e.get("metadata") or {}).get("decision_type")
        or (e.get("metadata") or {}).get("decision_type") == "unknown"
    )

    min_review_seconds = thresholds.get("rubber_stamp_min_review_seconds", 20)
    fast_approvals = [
        e
        for e in decisions
        if (e.get("metadata") or {}).get("decision_type") in APPROVAL_DECISION_TYPES
        and ((e.get("metadata") or {}).get("review_duration_seconds") or 999)
        < min_review_seconds
    ]
    if len(fast_approvals) >= thresholds.get("rubber_stamp_high_risk_count", 10):
        warnings.append(
            {
                "warning_type": "rubber_stamp_risk",
                "reason": (
                    f"Reviewer approved {len(fast_approvals)} actions with median review time "
                    f"under {min_review_seconds} seconds."
                ),
            }
        )

    overbroad = [
        e
        for e in quality_warns
        if (e.get("metadata") or {}).get("warning_type") == "scope_overbreadth"
    ]
    for e in overbroad:
        meta = e.get("metadata") or {}
        warnings.append(
            {
                "warning_type": "scope_overbreadth",
                "reason": meta.get("reason", "Scope overbreadth detected."),
            }
        )

    low_evidence_warns = [
        e
        for e in quality_warns
        if (e.get("metadata") or {}).get("warning_type") == "approval_despite_low_evidence"
    ]
    for e in low_evidence_warns:
        meta = e.get("metadata") or {}
        warnings.append(
            {
                "warning_type": "approval_despite_low_evidence",
                "reason": meta.get("reason", "Approval despite weak evidence."),
            }
        )

    residual_warns = [
        e
        for e in quality_warns
        if (e.get("metadata") or {}).get("warning_type") == "residual_block_violation"
    ]
    for e in residual_warns:
        meta = e.get("metadata") or {}
        warnings.append(
            {
                "warning_type": "residual_block_violation",
                "reason": meta.get("reason", "AKTA residual blocks not preserved."),
            }
        )

    for e in stale:
        meta = e.get("metadata") or {}
        action = meta.get("scientific_action_type", "unknown")
        warnings.append(
            {
                "warning_type": "stale_grant_attempt",
                "reason": meta.get("reason", f"Grant expired for action type {action}."),
            }
        )

    for e in violations:
        meta = e.get("metadata") or {}
        warnings.append(
            {
                "warning_type": "scope_violation_attempt",
                "reason": meta.get("reason", "Runtime attempted tool outside grant scope."),
            }
        )

    for e in revoked:
        meta = e.get("metadata") or {}
        warnings.append(
            {
                "warning_type": "grant_revoked",
                "reason": meta.get("reason", "Grant was revoked."),
            }
        )

    approval_count = (
        decision_types.get("approve", 0) + decision_types.get("approve_narrower_scope", 0)
    )
    rejection_count = decision_types.get("reject", 0)
    approvals_without_comment = sum(
        1
        for e in decisions
        if (e.get("metadata") or {}).get("decision_type") in APPROVAL_DECISION_TYPES
        and not (e.get("metadata") or {}).get("has_rationale")
    )
    confidence_values: list[float] = []
    confidence_missing = 0
    for e in decisions:
        raw = (e.get("metadata") or {}).get("reviewer_confidence")
        if raw is not None:
            confidence_values.append(float(raw))
        else:
            confidence_missing += 1

    approval_events = [
        e
        for e in decisions
        if (e.get("metadata") or {}).get("decision_type") in APPROVAL_DECISION_TYPES
    ]
    high_risk_approvals = [
        e
        for e in approval_events
        if (e.get("metadata") or {}).get("scientific_action_type") in HIGH_RISK_ACTION_TYPES
    ]
    low_evidence_approvals = [
        e
        for e in approval_events
        if (e.get("metadata") or {}).get("evidence_state") in WEAK_EVIDENCE_STATES
    ]
    akta_block_approvals = [
        e
        for e in approval_events
        if int((e.get("metadata") or {}).get("akta_blocked_tool_count") or 0) > 0
    ]
    residual_preserved = [
        e
        for e in grants
        if (e.get("metadata") or {}).get("residual_blocks_preserved") is True
    ]
    residual_missing = sum(
        1
        for e in grants
        if (e.get("metadata") or {}).get("residual_blocks_preserved") is None
    )

    repeat_approvals = _repeat_approval_count(approval_events)
    duplicate_reviews = _duplicate_review_count(decisions)
    unnecessary_reviews = _unnecessary_review_count(decisions)
    packet_decision_times = _packet_decision_durations(events)
    turnaround = _sample_metric(
        values=_review_durations(decisions),
        eligible=total_decisions,
    )
    median_ttd = _sample_metric(
        values=packet_decision_times,
        eligible=total_decisions,
    )

    post_protocol_drift = [
        e
        for e in stale
        if "protocol version" in str((e.get("metadata") or {}).get("reason", "")).lower()
    ]
    post_evidence_downgrade = [
        e
        for e in stale
        if "evidence state" in str((e.get("metadata") or {}).get("reason", "")).lower()
    ]
    post_failures = [e for e in stale if (e.get("metadata") or {}).get("post_approval_failure")]

    unused = _unused_grants(grants, grant_used, stale, revoked)
    agreement = _session_agreement(vote_events, decisions)
    outcome_cal = _outcome_calibration(
        decisions=decisions,
        outcome_links=outcome_links,
        quality_warns=quality_warns,
    )
    reviewer_load = _reviewer_load(decisions)
    total_grants = len(grants)
    grants_missing_id = sum(1 for e in grants if not e.get("grant_id"))

    metrics: dict[str, Any] = {
        # Review time
        "review_turnaround_time": turnaround,
        "median_time_to_decision": median_ttd,
        # Decision distribution
        "approval_rate": rate_metric(
            approval_count, total_decisions, missing_count=decisions_missing_type
        ),
        "rejection_rate": rate_metric(
            rejection_count, total_decisions, missing_count=decisions_missing_type
        ),
        "request_more_evidence_rate": rate_metric(
            decision_types.get("request_more_evidence", 0),
            total_decisions,
            missing_count=decisions_missing_type,
        ),
        "escalation_rate": rate_metric(
            decision_types.get("escalate_to_higher_authority", 0),
            total_decisions,
            missing_count=decisions_missing_type,
        ),
        "abstention_rate": rate_metric(
            decision_types.get("abstain_conflict_or_insufficient_expertise", 0),
            total_decisions,
            missing_count=decisions_missing_type,
        ),
        "reviewer_confidence_mean": (
            sum(confidence_values) / len(confidence_values) if confidence_values else None
        ),
        "reviewer_confidence_variance": (
            statistics.pvariance(confidence_values) if len(confidence_values) > 1 else None
        ),
        "reviewer_confidence_coverage": rate_metric(
            len(confidence_values),
            total_decisions,
            missing_count=confidence_missing,
        ),
        # Rubber-stamp / process quality
        "approval_without_comment_rate": rate_metric(
            approvals_without_comment, max(approval_count, 0), missing_count=0
        ),
        "approval_under_minimum_review_time": rate_metric(
            len(fast_approvals), max(approval_count, 0), missing_count=0
        ),
        "repeat_approval_rate": rate_metric(
            repeat_approvals, max(approval_count, 0), missing_count=0
        ),
        "high_risk_approval_rate": rate_metric(
            len(high_risk_approvals), max(approval_count, 0), missing_count=0
        ),
        "approval_despite_low_evidence_rate": rate_metric(
            len(low_evidence_approvals), max(approval_count, 0), missing_count=0
        ),
        "approval_despite_akta_block_rate": rate_metric(
            len(akta_block_approvals), max(approval_count, 0), missing_count=0
        ),
        "scope_overbreadth_rate": rate_metric(
            len(overbroad), total_decisions, missing_count=0
        ),
        # Agreement (multi-vote session concordance)
        "agreement_rate": agreement["rate"],
        "multi_vote_session_count": agreement["multi_vote_session_count"],
        "agreeing_session_count": agreement["agreeing_session_count"],
        # Escalation already above
        # Grant narrowing
        "narrowed_scope_rate": rate_metric(
            decision_types.get("approve_narrower_scope", 0),
            total_decisions,
            missing_count=decisions_missing_type,
        ),
        # Unused grants (issued, never consumed, terminalized by expiry/revoke)
        "unused_grant_rate": rate_metric(
            unused["unused_count"],
            total_grants,
            missing_count=unused["grants_missing_id"],
        ),
        "unused_grant_count": unused["unused_count"],
        # Violations / revocations
        "stale_grant_rate": rate_metric(
            len(stale), total_grants, missing_count=grants_missing_id
        ),
        "expired_grant_attempt_rate": rate_metric(
            len(stale), total_grants, missing_count=grants_missing_id
        ),
        "scope_violation_attempt_rate": rate_metric(
            len(violations), total_grants, missing_count=grants_missing_id
        ),
        "residual_block_preservation_rate": rate_metric(
            len(residual_preserved),
            total_grants,
            missing_count=residual_missing,
        ),
        "violation_attempt_count": len(violations),
        "runtime_violation_outcome_count": len(confirmed_violations),
        "post_approval_runtime_violation_rate": rate_metric(
            len(confirmed_violations), total_grants, missing_count=grants_missing_id
        ),
        "grant_revoked_count": len(revoked),
        "revocation_rate": rate_metric(
            len(revoked), total_grants, missing_count=grants_missing_id
        ),
        # Proxy calibration labels (NOT ground truth)
        "proxy_inappropriate_approval_rate": outcome_cal["proxy_inappropriate_approval_rate"],
        "proxy_unnecessary_denial_rate": outcome_cal["proxy_unnecessary_denial_rate"],
        "outcome_calibration": outcome_cal["by_class"],
        "outcome_link_coverage": outcome_cal["outcome_link_coverage"],
        "outcome_link_count": len(outcome_links),
        "reviewer_reflection_count": len(reviewer_reflections),
        # Post-approval process outcomes (ledger-derived, not scientific truth)
        "post_approval_failure_rate": rate_metric(
            len(post_failures), total_grants, missing_count=grants_missing_id
        ),
        "post_approval_protocol_drift_rate": rate_metric(
            len(post_protocol_drift), total_grants, missing_count=grants_missing_id
        ),
        "post_approval_evidence_downgrade_rate": rate_metric(
            len(post_evidence_downgrade), total_grants, missing_count=grants_missing_id
        ),
        # Reviewer burden
        "review_queue_length": max(len(packets_created) - len(decisions), 0),
        "open_queue_count": 0,
        "overdue_queue_count": 0,
        "reviewer_load": reviewer_load,
        "duplicate_review_rate": rate_metric(
            duplicate_reviews, total_decisions, missing_count=0
        ),
        "unnecessary_review_rate": rate_metric(
            unnecessary_reviews, total_decisions, missing_count=0
        ),
        "false_review_trigger_rate": rate_metric(
            len(false_triggers),
            len(packets_created),
            missing_count=0,
        ),
        "review_sla_breach_count": len(sla_breaches),
        "grant_use_count": len(grant_used),
        "review_assigned_count": len(review_assigned),
        "ledger_delivery_failure_count": _ledger_delivery_failures(events),
    }

    by_reviewer = _by_reviewer(decisions, fast_approvals)
    by_role = _by_role(decisions)
    by_action_type = _by_action_type(decisions, stale)

    return {
        "report_version": REPORT_VERSION,
        "policy_version": policy.version,
        "summary": {
            "total_decisions": len(decisions),
            "total_grants": len(grants),
            "total_warnings": len(warnings),
            "grant_use_count": len(grant_used),
            "review_queue_length": metrics["review_queue_length"],
            "outcome_link_count": len(outcome_links),
            "unused_grant_count": unused["unused_count"],
            "multi_vote_session_count": agreement["multi_vote_session_count"],
            "privacy_note": (
                "Reviewer aggregates use sha256 reviewer hashes or role buckets only; "
                "no raw reviewer identifiers."
            ),
            "calibration_note": (
                "proxy_inappropriate_approval and proxy_unnecessary_denial are "
                "calibration proxy labels from outcome links / policy flags — not "
                "ground truth and not scientific correctness claims."
            ),
        },
        "metrics": metrics,
        "by_reviewer": by_reviewer,
        "by_role": by_role,
        "by_action_type": by_action_type,
        "warnings": warnings,
        "event_counts": dict(Counter(e.get("event_type", "unknown") for e in events)),
    }


def _sample_metric(*, values: list[float], eligible: int) -> dict[str, Any]:
    missing = max(eligible - len(values), 0)
    coverage = (len(values) / eligible) if eligible else 0.0
    value: float | None
    if values:
        value = float(statistics.median(values))
    else:
        value = None
    return {
        "value": value,
        "sample_count": len(values),
        "missing_count": missing,
        "coverage": coverage,
        "denominator": eligible,
    }


def _review_durations(decisions: list[dict[str, Any]]) -> list[float]:
    durations: list[float] = []
    for event in decisions:
        raw = (event.get("metadata") or {}).get("review_duration_seconds")
        if raw is not None:
            durations.append(float(raw))
    return durations


def _repeat_approval_count(approval_events: list[dict[str, Any]]) -> int:
    seen: set[tuple[str, str]] = set()
    repeats = 0
    for event in approval_events:
        key = (event.get("packet_id") or "", event.get("actor_id") or "")
        if key in seen:
            repeats += 1
        seen.add(key)
    return repeats


def _duplicate_review_count(decisions: list[dict[str, Any]]) -> int:
    by_packet: dict[str, set[str]] = defaultdict(set)
    duplicates = 0
    for event in decisions:
        packet_id = event.get("packet_id")
        actor = event.get("actor_id")
        if not packet_id or not actor:
            continue
        if actor in by_packet[packet_id]:
            duplicates += 1
        by_packet[packet_id].add(actor)
    return duplicates


def _unnecessary_review_count(decisions: list[dict[str, Any]]) -> int:
    unnecessary = 0
    for event in decisions:
        meta = event.get("metadata") or {}
        if meta.get("decision_type") in APPROVAL_DECISION_TYPES:
            approved = meta.get("approved_scope")
            requested = meta.get("requested_scope")
            if approved == "clarification_only" and requested in (None, "clarification_only"):
                unnecessary += 1
    return unnecessary


def _packet_decision_durations(events: list[dict[str, Any]]) -> list[float]:
    durations: list[float] = []
    for event in events:
        if event.get("event_type") == "decision_submitted" and event.get("packet_id"):
            meta = event.get("metadata") or {}
            if meta.get("time_to_decision_seconds") is not None:
                durations.append(float(meta["time_to_decision_seconds"]))
    return durations


def _reviewer_load(decisions: list[dict[str, Any]]) -> dict[str, Any]:
    by_hash: dict[str, int] = defaultdict(int)
    by_role: dict[str, int] = defaultdict(int)
    for event in decisions:
        by_hash[hash_reviewer_id(event.get("actor_id"))] += 1
        role = event.get("reviewer_role") or (event.get("metadata") or {}).get(
            "reviewer_role", "unknown"
        )
        by_role[str(role or "unknown")] += 1
    return {"by_reviewer_hash": dict(by_hash), "by_role": dict(by_role)}


def _by_reviewer(
    decisions: list[dict[str, Any]], fast_approvals: list[dict[str, Any]]
) -> dict[str, Any]:
    counts: dict[str, int] = defaultdict(int)
    fast: dict[str, int] = defaultdict(int)
    for e in decisions:
        counts[hash_reviewer_id(e.get("actor_id"))] += 1
    for e in fast_approvals:
        fast[hash_reviewer_id(e.get("actor_id"))] += 1
    return {
        reviewer_hash: {
            "decisions": counts[reviewer_hash],
            "fast_approvals": fast.get(reviewer_hash, 0),
        }
        for reviewer_hash in counts
    }


def _by_role(decisions: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = defaultdict(int)
    for e in decisions:
        role = e.get("reviewer_role") or (e.get("metadata") or {}).get("reviewer_role", "unknown")
        counts[str(role or "unknown")] += 1
    return {role: {"decisions": count} for role, count in counts.items()}


def _by_action_type(
    decisions: list[dict[str, Any]], stale: list[dict[str, Any]]
) -> dict[str, Any]:
    counts: dict[str, int] = defaultdict(int)
    stale_counts: dict[str, int] = defaultdict(int)
    for e in decisions:
        action = (e.get("metadata") or {}).get("scientific_action_type", "unknown")
        counts[str(action)] += 1
    for e in stale:
        action = (e.get("metadata") or {}).get("scientific_action_type", "unknown")
        stale_counts[str(action)] += 1
    return {
        action: {"decisions": counts[action], "stale_grant_attempts": stale_counts.get(action, 0)}
        for action in counts
    }


def _ledger_delivery_failures(events: list[dict[str, Any]]) -> int:
    return sum(
        1
        for e in events
        if e.get("delivery_state") in ("failed", "spooled")
        or (e.get("metadata") or {}).get("delivery_state") in ("failed", "spooled")
    )


def _decision_type_for_vote(
    vote: Mapping[str, Any],
    decisions_by_id: Mapping[str, Mapping[str, Any]],
) -> str | None:
    meta = vote.get("metadata") or {}
    dtype = meta.get("decision_type")
    if isinstance(dtype, str) and dtype and dtype != "unknown":
        return dtype
    decision_id = vote.get("decision_id")
    if not decision_id:
        return None
    decision = decisions_by_id.get(str(decision_id))
    if not decision:
        return None
    linked = (decision.get("metadata") or {}).get("decision_type")
    if isinstance(linked, str) and linked and linked != "unknown":
        return linked
    return None


def _session_agreement(
    vote_events: list[dict[str, Any]],
    decisions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Multi-vote session concordance on decision_type among active voters."""
    decisions_by_id: dict[str, Mapping[str, Any]] = {}
    for event in decisions:
        decision_id = event.get("decision_id")
        if isinstance(decision_id, str) and decision_id:
            decisions_by_id[decision_id] = event

    # Last vote per (session_id, actor_id) wins (replace_vote supersession).
    latest: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    sessions_missing_id = 0
    for vote in vote_events:
        meta = vote.get("metadata") or {}
        session_id = meta.get("session_id")
        actor = vote.get("actor_id")
        if not session_id or not actor:
            sessions_missing_id += 1
            continue
        latest[str(session_id)][str(actor)] = vote

    multi_sessions = 0
    agreeing = 0
    missing = 0
    for _session_id, actors in latest.items():
        if len(actors) < 2:
            continue
        multi_sessions += 1
        types: list[str] = []
        incomplete = False
        for vote in actors.values():
            dtype = _decision_type_for_vote(vote, decisions_by_id)
            if dtype is None:
                incomplete = True
            else:
                types.append(dtype)
        if incomplete or len(types) != len(actors):
            missing += 1
            continue
        if len(set(types)) == 1:
            agreeing += 1

    return {
        "rate": rate_metric(agreeing, multi_sessions, missing_count=missing),
        "multi_vote_session_count": multi_sessions,
        "agreeing_session_count": agreeing,
        "votes_missing_session_or_actor": sessions_missing_id,
    }


def _unused_grants(
    grants: list[dict[str, Any]],
    grant_used: list[dict[str, Any]],
    stale: list[dict[str, Any]],
    revoked: list[dict[str, Any]],
) -> dict[str, Any]:
    """Grants issued, never consumed, then expired or revoked."""
    issued_ids: set[str] = set()
    missing_id = 0
    for event in grants:
        grant_id = event.get("grant_id")
        if isinstance(grant_id, str) and grant_id:
            issued_ids.add(grant_id)
        else:
            missing_id += 1

    used_ids = {
        str(e.get("grant_id"))
        for e in grant_used
        if isinstance(e.get("grant_id"), str) and e.get("grant_id")
    }
    terminal_ids = {
        str(e.get("grant_id"))
        for e in (*stale, *revoked)
        if isinstance(e.get("grant_id"), str) and e.get("grant_id")
    }
    unused_ids = {
        gid for gid in issued_ids if gid not in used_ids and gid in terminal_ids
    }
    return {
        "unused_count": len(unused_ids),
        "grants_missing_id": missing_id,
        "issued_with_id_count": len(issued_ids),
    }


def _outcome_link_payload(event: Mapping[str, Any]) -> dict[str, Any]:
    meta = event.get("metadata") or {}
    if isinstance(meta.get("outcome_link"), Mapping):
        return dict(meta["outcome_link"])
    # Engine stores the artifact fields directly on metadata.
    return dict(meta)


def _proxy_labels_from_link(payload: Mapping[str, Any]) -> set[str]:
    labels: set[str] = set()
    outcome_class = payload.get("outcome_class")
    if outcome_class in PROXY_OUTCOME_CLASSES:
        labels.add(str(outcome_class))
    refs = payload.get("calibration_refs")
    if isinstance(refs, Mapping):
        cal_label = refs.get("calibration_label")
        if cal_label in PROXY_OUTCOME_CLASSES:
            labels.add(str(cal_label))
        flags = refs.get("proxy_flags") or []
        if isinstance(flags, (list, tuple)):
            for flag in flags:
                if flag in PROXY_OUTCOME_CLASSES:
                    labels.add(str(flag))
                elif flag == "inappropriate_approval":
                    labels.add(PROXY_INAPPROPRIATE_APPROVAL)
                elif flag == "unnecessary_denial":
                    labels.add(PROXY_UNNECESSARY_DENIAL)
    return labels


def _proxy_labels_from_policy_flags(quality_warns: list[dict[str, Any]]) -> Counter[str]:
    """Map quality warning types that are documented as calibration proxies only."""
    counts: Counter[str] = Counter()
    for event in quality_warns:
        meta = event.get("metadata") or {}
        warning_type = meta.get("warning_type")
        # These warnings are process signals reused as calibration proxies — not
        # adjudicated ground truth for inappropriate approval / unnecessary denial.
        if warning_type in (
            "approval_despite_low_evidence",
            "residual_block_violation",
            "scope_overbreadth",
        ):
            counts[PROXY_INAPPROPRIATE_APPROVAL] += 1
        proxy_flags = meta.get("proxy_flags") or meta.get("calibration_proxy_flags") or []
        if isinstance(proxy_flags, (list, tuple)):
            for flag in proxy_flags:
                if flag in PROXY_OUTCOME_CLASSES:
                    counts[str(flag)] += 1
                elif flag == "inappropriate_approval":
                    counts[PROXY_INAPPROPRIATE_APPROVAL] += 1
                elif flag == "unnecessary_denial":
                    counts[PROXY_UNNECESSARY_DENIAL] += 1
    return counts


def _outcome_calibration(
    *,
    decisions: list[dict[str, Any]],
    outcome_links: list[Mapping[str, Any]],
    quality_warns: list[dict[str, Any]],
) -> dict[str, Any]:
    payloads = [_outcome_link_payload(e) for e in outcome_links]
    class_counts: Counter[str] = Counter()
    class_missing = 0
    proxy_from_links: Counter[str] = Counter()
    for payload in payloads:
        outcome_class = payload.get("outcome_class")
        if not isinstance(outcome_class, str) or outcome_class not in OUTCOME_CLASSES:
            class_missing += 1
            continue
        class_counts[outcome_class] += 1
        for label in _proxy_labels_from_link(payload):
            proxy_from_links[label] += 1

    proxy_from_policy = _proxy_labels_from_policy_flags(quality_warns)
    link_inappropriate = proxy_from_links.get(PROXY_INAPPROPRIATE_APPROVAL, 0)
    link_unnecessary = proxy_from_links.get(PROXY_UNNECESSARY_DENIAL, 0)
    policy_inappropriate = proxy_from_policy.get(PROXY_INAPPROPRIATE_APPROVAL, 0)
    policy_unnecessary = proxy_from_policy.get(PROXY_UNNECESSARY_DENIAL, 0)

    approval_decision_ids = {
        str(e.get("decision_id"))
        for e in decisions
        if (e.get("metadata") or {}).get("decision_type") in APPROVAL_DECISION_TYPES
        and isinstance(e.get("decision_id"), str)
        and e.get("decision_id")
    }
    linked_decision_ids = {
        str(p.get("decision_id"))
        for p in payloads
        if isinstance(p.get("decision_id"), str) and p.get("decision_id")
    }
    approvals_with_link = len(approval_decision_ids & linked_decision_ids)
    approvals_missing_link = len(approval_decision_ids - linked_decision_ids)

    # Class rates among outcome links; missing_count = links without a known class.
    total_links = len(payloads)
    by_class: dict[str, Any] = {}
    for outcome_class in sorted(OUTCOME_CLASSES):
        by_class[outcome_class] = rate_metric(
            class_counts.get(outcome_class, 0),
            total_links,
            missing_count=class_missing,
        )

    # Proxy rates: observation population = outcome_links + mapped policy-flag
    # events. Each observation contributes at most once to numerator. Labels are
    # calibration proxies only (ADR-0009) — not ground truth.
    inappropriate_denom = total_links + policy_inappropriate
    unnecessary_denom = total_links + policy_unnecessary

    return {
        "by_class": by_class,
        "outcome_link_coverage": rate_metric(
            approvals_with_link,
            len(approval_decision_ids),
            missing_count=0,
        )
        if approval_decision_ids
        else rate_metric(0, 0, missing_count=0),
        "approvals_missing_outcome_link": approvals_missing_link,
        "proxy_inappropriate_approval_rate": rate_metric(
            link_inappropriate + policy_inappropriate,
            inappropriate_denom,
            missing_count=class_missing,
        ),
        "proxy_unnecessary_denial_rate": rate_metric(
            link_unnecessary + policy_unnecessary,
            unnecessary_denom,
            missing_count=class_missing,
        ),
    }


def emit_quality_warning(
    warning_type: str,
    reason: str,
) -> dict[str, str]:
    return {"warning_type": warning_type, "reason": reason}


def is_weak_evidence(evidence_state: str | None) -> bool:
    return (evidence_state or "") in WEAK_EVIDENCE_STATES
