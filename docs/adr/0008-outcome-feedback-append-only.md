# ADR-0008: Outcome feedback append-only artifacts

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00..05
- Related: [ADR-0001](0001-institutional-review-boundaries.md), [ADR-0007](0007-runtime-evidence-and-ovk-boundary.md), [migration_outcome_feedback.md](../migration_outcome_feedback.md)

## Context

Institutional pilots need to bind post-execution observations and reviewer reflections to the authorizing chain without rewriting signed decisions or grants. AS-05 already provides reconstructable runtime evidence rows. AS-07 will consume outcome links for privacy-safe quality aggregates and calibration proxies; those metrics must not treat outcomes as scientific ground truth or mutate prior artifacts.

## Decision

1. **New append-only artifacts**
   - `schemas/scope_outcome_link.schema.json` (`schema_version`: `scope-outcome-link-v1`) binds `action_chain_id`, `decision_id` / `decision_hash`, optional `grant_id` / `grant_hash`, `execution_run_id`, optional `scientific_memory_outcome_id`, `calibration_refs`, `outcome_class`, `recorded_at`, and content digest `outcome_hash`.
   - `schemas/scope_reviewer_reflection.schema.json` (`schema_version`: `scope-reviewer-reflection-v1`) is a new artifact that points at the original `decision_hash` and never patches the decision.
2. **Engine APIs** `ScopeEngine.append_outcome_link` and `ScopeEngine.append_reviewer_reflection` validate bindings (fail closed on chain / digest mismatch) and append ledger events only (`event_type`: `outcome_link`, `reviewer_reflection`). Decision and grant bytes are not rewritten.
3. **Immutability enforcement:** after an `outcome_link` exists for a `decision_id`, subsequent feedback APIs reject a decision whose bytes no longer verify to the linked `decision_hash`. Callers may use the returned `_frozen_decision` mapping, which raises `TypeError` on mutation.
4. **Scientific Memory:** `scientific_memory_outcome_id` may be null. Referencing it with an empty/missing value fails closed.
5. **Quality hooks (AS-07):** stable event types and iterators (`iter_outcome_link_events`, `iter_reviewer_reflection_events`) plus count fields `outcome_link_count` / `reviewer_reflection_count`. Calibration rates, denominators, and proxy interpretation remain AS-07.

## Consequences

- Pilots can append outcomes/reflections without schema changes to decisions or grants.
- AS-07 may aggregate `outcome_class` and `calibration_refs` as proxy labels with missingness; it must not rewrite decisions.
- Hash fields `outcome_hash` and `reflection_hash` are included in the shared contracts `HASH_FIELDS` set so digests strip correctly.

## Non-claims

Outcome links and reflections record custody of post-decision observations and reviewer notes. They do not certify scientific correctness, replace AKTA admissibility, prove WORM retention, or establish ground truth for inappropriate approvals / unnecessary denials. See ADR-0001.
