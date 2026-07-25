# Migration: reviewer independence (SCOPE-AS-02)

## Summary

SCOPE-AS-02 adds a versioned `reviewer.independence` object on decisions. Production and execution-adjacent paths require a complete block inside the signed payload. Legacy `conflict_declared` remains readable.

## Schema profile

| Profile | Recognition | Writers | Production / execution-adjacent |
|---------|-------------|---------|----------------------------------|
| Legacy | No `independence` object | Historical fixtures only | Rejected (missing conflict declaration) |
| Independence v1 | `independence.independence_schema_version == "scope-reviewer-independence-v1"` | Decision submit / sign | Required complete block |

## Field notes

| Field | Notes |
|-------|-------|
| `reviewer.conflict_declared` | Legacy bool; mirrored from `independence.conflict_declaration.declared` when present |
| `independence.conflict_declaration` | Structured: `declared` (bool) + `declared_at` + optional `statement` |
| `relationship_to_*` | `none` / `same_team` / `same_org` / `direct_collaborator` / `unknown` — unknown allowed and recorded |
| `blinding_condition` | `blinded` implies `saw_model_recommendations=false` |
| `identity_assurance_level` | Optional on independence; must match provenance when both set |
| `review_mode` | First-class enum (ADR-0005 / AS-03); execution-adjacent modes trigger independence even outside `SCOPE_PRODUCTION_MODE` |

## Compatibility

- **Read-only legacy:** Decisions with only `conflict_declared` still validate against `scope_decision.schema.json` (independence optional at schema level).
- **New writers:** Prefer supplying full `independence`. `DecisionEngine.submit` attaches and validates when production or execution-adjacent mode applies.
- **Signing:** `sign_decision` re-hashes after ensuring independence is inside the payload; production / execution-adjacent refuse incomplete blocks.
- **Verification:** `verify_decision_for_grant` step `reviewer_independence` fail-closes on missing conflict declaration or role/blinding inconsistency.

## Rollback

Do not rewrite historical decisions. Disable enforcement only by reverting this change set or turning off production / execution-adjacent modes. Schema remains additive.

## Explicit non-claims

Independence evidence ≠ proof of honesty or competence (ADR-0004).
