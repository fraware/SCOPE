# ADR-0009: Quality metrics privacy and calibration proxies

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00..06
- Related: [ADR-0001](0001-institutional-review-boundaries.md), [ADR-0008](0008-outcome-feedback-append-only.md), [quality_metrics.md](../quality_metrics.md), [migration_quality_metrics.md](../migration_quality_metrics.md)

## Context

Institutional pilots need privacy-safe aggregates for review burden and decision-process quality, including outcome-linked calibration signals from AS-06. Aggregates must not expose reviewer PII, must report denominators and missingness for every rate, and must not claim scientific ground truth for "inappropriate approval" or "unnecessary denial" labels.

## Decision

1. **Report version** `3.0` for `schemas/quality_report.schema.json`. Rate fields are objects with `numerator`, `denominator`, `missing_count`, `coverage`, and `rate` (nullable when observed denominator is zero — fail closed).
2. **Sample metrics** (e.g. `review_turnaround_time`) report `value`, `sample_count`, `missing_count`, `coverage`, `denominator`.
3. **New / extended work-order metrics** (ledger-derived only; decisions/grants immutable):
   - review time (`review_turnaround_time`, `median_time_to_decision`)
   - agreement (`agreement_rate` — multi-vote session concordance on `decision_type`)
   - escalation (`escalation_rate`)
   - grant narrowing (`narrowed_scope_rate`)
   - unused grants (`unused_grant_rate` — issued, never consumed, then expired or revoked)
   - violations / revocations (attempt + confirmed counts and rates)
   - proxy inappropriate approval / unnecessary denial (from `outcome_class`, `calibration_refs`, and documented policy warning flags only)
   - outcome calibration (`outcome_calibration` by `outcome_class` + `outcome_link_coverage` missingness)
   - reviewer burden (`reviewer_load`, queue metrics)
4. **Privacy:** `by_reviewer` and `reviewer_load.by_reviewer_hash` use `sha256:` digests of reviewer ids (scoped prefix). Role-bucket maps remain. Raw `reviewer_id` / `actor_id` values must not appear in aggregates.
5. **Non-mutation:** Quality analysis reads ledger events only (including AS-06 `outcome_link` / `reviewer_reflection`). It never patches decisions or grants.

## Consequences

- Consumers of report_version `2.0` float rates must migrate to structured rate objects (see migration notes).
- Calibration dashboards can show proxy labels with explicit coverage/missingness; operators must not treat proxies as adjudicated error.

## Non-claims

Quality metrics describe **process** custody and calibration aids. They do **not** certify scientific correctness, prove reviewer honesty/competence, establish ground truth for inappropriate approvals or unnecessary denials, replace AKTA admissibility, or imply WORM/IdP readiness. See ADR-0001 and ADR-0008.
