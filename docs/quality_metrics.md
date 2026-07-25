# Quality Metrics

SCOPE measures whether **review process custody** is meaningful through ledger-backed analytics (`report_version` **3.0**, SCOPE-AS-07 / ADR-0009).

## Explicit non-claims

- Metrics do **not** certify scientific correctness or replace AKTA admissibility.
- `proxy_inappropriate_approval` and `proxy_unnecessary_denial` are **calibration proxy labels** derived from outcome links and documented policy flags. They are **not** adjudicated ground truth and must not be reported as error rates without that caveat.
- Aggregates do **not** prove reviewer honesty or competence (see ADR-0004).
- Quality analysis never mutates decisions or grants (see ADR-0008).

## Rate object shape

Every rate is:

| Field | Meaning |
|-------|---------|
| `numerator` | Count of positive observations |
| `denominator` | Eligible population size |
| `missing_count` | Eligible rows lacking data needed to classify |
| `coverage` | `(denominator - missing_count) / denominator` (0 when denominator is 0) |
| `rate` | `numerator / (denominator - missing_count)`, or `null` when observed denominator is 0 (fail closed) |

Sample metrics (`review_turnaround_time`, `median_time_to_decision`) use `value`, `sample_count`, `missing_count`, `coverage`, `denominator`.

## Work-order metrics

| Metric | Source | Notes |
|--------|--------|-------|
| Review time | `review_turnaround_time`, `median_time_to_decision` | Median seconds; coverage for missing durations |
| Agreement | `agreement_rate` | Multi-vote session concordance on `decision_type` (≥2 distinct voters) |
| Escalation | `escalation_rate` | `escalate_to_higher_authority` decisions |
| Grant narrowing | `narrowed_scope_rate` | `approve_narrower_scope` |
| Unused grants | `unused_grant_rate` | Issued, never consumed, then expired or revoked |
| Violations / revocations | attempt + confirmed counts; `revocation_rate`, `scope_violation_attempt_rate`, `post_approval_runtime_violation_rate` | Ledger event tallies |
| Inappropriate approvals / unnecessary denials | `proxy_*_rate` | **Proxy labels only** from `outcome_class` / `calibration_refs` / policy warning flags |
| Outcome calibration | `outcome_calibration.*`, `outcome_link_coverage` | Per-class rates among outcome links + approval missingness |
| Reviewer burden | `reviewer_load`, queue length / open / overdue | Load by hashed reviewer id + role bucket |

## Privacy

- `by_reviewer` and `reviewer_load.by_reviewer_hash` keys are `sha256:` digests (`scope.quality.hash_reviewer_id`).
- Role buckets (`by_role`, `reviewer_load.by_role`) carry no personal identifiers.
- Raw `reviewer_id` / `actor_id` values must not appear in aggregates.

## Core decision distribution

| Metric | Description |
|--------|-------------|
| `approval_rate` / `rejection_rate` | Decision type distribution |
| `request_more_evidence_rate` | Rate of evidence requests |
| `escalation_rate` / `abstention_rate` | Escalation and abstention rates |
| `reviewer_confidence_mean` / `variance` | Confidence sample stats |
| `reviewer_confidence_coverage` | Share of decisions with confidence present |

## Rubber-stamp detection

| Metric | Description |
|--------|-------------|
| `approval_without_comment_rate` | Approvals lacking rationale |
| `approval_under_minimum_review_time` | Fast approvals below threshold |
| `repeat_approval_rate` | Same reviewer approving same packet twice |
| `high_risk_approval_rate` | Approvals on A8/A9/A10 action types |
| `approval_despite_low_evidence_rate` | Approvals when evidence is E0/E1/E2 |
| `approval_despite_akta_block_rate` | Approvals when AKTA blocked tools present |

## Scope quality

| Metric | Description |
|--------|-------------|
| `scope_overbreadth_rate` | Approvals exceeding requested scope |
| `stale_grant_rate` / `expired_grant_attempt_rate` | Post-expiration grant use |
| `scope_violation_attempt_rate` | Runtime tool violation attempts |
| `narrowed_scope_rate` | `approve_narrower_scope` decisions |
| `residual_block_preservation_rate` | Grants preserving AKTA blocked tools |
| `unused_grant_rate` | Issued never consumed before expiry/revoke |

## Agreement

| Metric | Description |
|--------|-------------|
| `agreement_rate` | Fraction of multi-vote sessions where all active voters share the same `decision_type` |
| `multi_vote_session_count` | Sessions with ≥2 distinct voters |
| `agreeing_session_count` | Sessions counted in the agreement numerator |

Active vote = last `reviewer_vote_recorded` per `(session_id, actor_id)` (supports `replace_vote`).

## Outcome calibration (proxies)

| Metric | Description |
|--------|-------------|
| `outcome_calibration.<outcome_class>` | Rate of each AS-06 `outcome_class` among outcome links |
| `outcome_link_coverage` | Share of approval decisions that have an outcome link |
| `outcome_link_count` / `reviewer_reflection_count` | Append-only event tallies |
| `proxy_inappropriate_approval_rate` | Proxy label rate (links + policy flags) |
| `proxy_unnecessary_denial_rate` | Proxy label rate (links + policy flags) |

Policy warning types treated as **inappropriate-approval calibration proxies** (not ground truth): `approval_despite_low_evidence`, `residual_block_violation`, `scope_overbreadth`. Explicit `proxy_flags` / `calibration_proxy_flags` on warning metadata are also counted when present.

## Review burden

| Metric | Description |
|--------|-------------|
| `review_queue_length` | Packets created minus decisions submitted |
| `open_queue_count` / `overdue_queue_count` | Disk queue (filled by engine when `queue_dir` is used) |
| `reviewer_load` | `{by_reviewer_hash, by_role}` |
| `duplicate_review_rate` | Duplicate reviewer participation per packet |
| `unnecessary_review_rate` | Clarification-only approvals on low-scope packets |
| `false_review_trigger_rate` | Packets created despite `no_review_needed` |

## Warnings

| Type | Meaning |
|------|---------|
| `rubber_stamp_risk` | Very fast approvals on high-risk actions |
| `scope_overbreadth` | Approved scope exceeds packet need |
| `approval_despite_low_evidence` | Approval with weak evidence state |
| `residual_block_violation` | Approval may not preserve AKTA blocks |
| `stale_grant_attempt` | Grant used after expiration |
| `scope_violation_attempt` | Tool outside grant scope |
| `ledger_delivery_failure` | Remote ledger delivery failed |
| `review_sla_overdue` | Queue entries past SLA |

## Review queue lifecycle

```
open → assigned → in_review → decided → granted → closed
         ↓           ↓
   needs_information  escalated
         ↓           ↓
       expired (reopen → open)
       cancelled / closed (terminal without grant)
```

Grants require `decided → granted`.

## Generate report

```bash
scope quality report --ledger logs/scope_events.jsonl --out report.json \
  --queue-dir .scope/queues
```

Thresholds: `policy/quality_metrics.yaml`.

## Ledger events

Quality analytics derive from:

- `packet_created`, `review_assigned`, `review_opened`, `artifact_viewed`
- `decision_submitted` (evidence state, AKTA block count, timing metadata)
- `reviewer_vote_recorded` (session concordance; includes `decision_type` when recorded)
- `grant_issued` (with `residual_blocks_preserved`)
- `grant_used` / `runtime_consume`, `grant_expired`, `grant_revoked`
- `runtime_scope_violation_attempted`, `runtime_blocked` (and legacy aliases)
- `outcome_link`, `reviewer_reflection` (append-only; never rewrite decisions — ADR-0008)
- `quality_warning_emitted`, `false_review_trigger`

## Interpretation guide

1. Prefer rates with high `coverage`; low coverage means under-observed, not "good".
2. Treat `rate: null` as indeterminate (empty observed denominator), not zero.
3. Compare proxy rates only within the same calibration set / policy version.
4. Never publish proxy labels as "false approval rate" without stating they are proxies.

## Related

- [ADR-0009](adr/0009-quality-metrics-privacy-and-calibration.md)
- [migration_quality_metrics.md](migration_quality_metrics.md)
- Offline gates: `python scripts/run_institutional_offline_gates.py`
