# Migration: quality metrics (SCOPE-AS-07)

## Summary

Quality reports move to `report_version` **3.0** with structured rates (numerator / denominator / missing_count / coverage), privacy-hashed reviewer aggregates, and outcome-link calibration proxies. Decisions and grants remain immutable; aggregates read ledger events only (ADR-0009).

## Breaking changes

| Area | Before (2.0) | After (3.0) |
|------|--------------|-------------|
| Rate fields | bare `float` | `{numerator, denominator, missing_count, coverage, rate}` |
| `review_turnaround_time` / `median_time_to_decision` | `float \| null` | sample object with `value` + coverage |
| `reviewer_load` | `{raw_reviewer_id: count}` | `{by_reviewer_hash, by_role}` |
| `by_reviewer` keys | raw `actor_id` | `sha256:` reviewer hash |
| Outcome calibration | counts only | class rates + proxy rates + missingness |

Use `scope.quality.rate_value(metric)` when a scalar rate is needed.

## New metrics

- `agreement_rate`, `multi_vote_session_count`, `agreeing_session_count`
- `unused_grant_rate`, `unused_grant_count`
- `revocation_rate`, `violation_attempt_count`
- `proxy_inappropriate_approval_rate`, `proxy_unnecessary_denial_rate` (calibration proxies only)
- `outcome_calibration` (per `outcome_class` rate objects)
- `outcome_link_coverage`

## Compatibility

- Historical ledgers without outcome links / votes remain valid; rates report `coverage` / `missing_count` honestly (empty denominators → `rate: null`).
- Schema: `schemas/quality_report.schema.json` (`report_version` const `3.0`).
- Vote ledger metadata gains additive `decision_type` on `reviewer_vote_recorded` (join via `decision_id` still supported).

## Rollback

Pin consumers to report_version `2.0` readers only if required; do not rewrite ledger rows. Reverting AS-07 code restores float rates but loses structured missingness.

## Non-claims

See [ADR-0009](adr/0009-quality-metrics-privacy-and-calibration.md) and [quality_metrics.md](quality_metrics.md).
