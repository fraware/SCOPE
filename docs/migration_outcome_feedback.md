# Migration: outcome feedback (SCOPE-AS-06)

## Summary

Outcomes and reviewer reflections are append-only ledger artifacts bound to immutable decision/grant digests. Signed decision and grant bytes are never patched. Runtime evidence from SCOPE-AS-05 remains the reconstructable preflight/consume path; outcome links attach after execution observations.

## Schemas

| Artifact | Path | `schema_version` |
|----------|------|------------------|
| Outcome link | `schemas/scope_outcome_link.schema.json` | `scope-outcome-link-v1` |
| Reviewer reflection | `schemas/scope_reviewer_reflection.schema.json` | `scope-reviewer-reflection-v1` |

## Ledger event types (stable for AS-07)

| `event_type` | Role |
|--------------|------|
| `outcome_link` | Append-only outcome binding (`metadata` carries the outcome_link artifact) |
| `reviewer_reflection` | Append-only reflection pointing at original `decision_hash` |

## Engine APIs

```python
engine.append_outcome_link(
    decision,
    outcome_class="execution_succeeded",
    grant=grant,
    execution_run_id="run-1",
)
engine.append_reviewer_reflection(
    decision,
    {"summary": "Would keep the same approval given the outcome."},
)
```

Both return the hashed artifact and include `_frozen_decision` (in-memory freeze; mutation raises `TypeError`). Ledger rows exclude the `_frozen_decision` sidecar.

## Compatibility

- Historical ledgers without these event types remain valid.
- Quality reports gain count fields `outcome_link_count` and `reviewer_reflection_count`; calibration rates and structured missingness are in SCOPE-AS-07 ([migration_quality_metrics.md](migration_quality_metrics.md)).
- Shared contracts `HASH_FIELDS` gains `outcome_hash` and `reflection_hash` (additive).

## Fail-closed rules

- Mismatched `action_chain_id` or `decision_hash` / `grant_hash` → reject
- Mutated decision bytes after an `outcome_link` for that `decision_id` → reject
- Empty `scientific_memory_outcome_id` or `execution_run_id` when provided → reject
- Unknown `outcome_class` → reject

## Rollback

Stop calling the new APIs; leave historical `outcome_link` / `reviewer_reflection` rows intact. Do not rewrite decisions or grants to “undo” outcomes.

## Non-claims

See [ADR-0008](adr/0008-outcome-feedback-append-only.md) and [ADR-0001](adr/0001-institutional-review-boundaries.md).
