# ADR-0004: Reviewer independence evidence bounds

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00 (`docs/baselines/SCOPE-AS-00/`), SCOPE-AS-01 packet freeze
- Related: [ADR-0001](0001-institutional-review-boundaries.md), [threat_model.md](../threat_model.md), [migration_reviewer_independence.md](../migration_reviewer_independence.md)

## Context

Institutional review must record whether a reviewer declared conflicts, how they relate to evidence producers and action owners, what they attested to review, and whether model recommendations were visible under a blinding condition. Before SCOPE-AS-02, decisions carried only a legacy `reviewer.conflict_declared` boolean. That is insufficient for production signing and execution-adjacent paths, and it invites overclaiming: a recorded declaration is not proof that the reviewer was honest, competent, or free of collusion.

## Decision

1. **Versioned `reviewer.independence` object** (`independence_schema_version`: `scope-reviewer-independence-v1`) is part of the signed decision payload (included under `reviewer` before `decision_hash` / signature).
2. **Required fields** on new writers for independence-enforced paths: role (and optional domain), optional `identity_assurance_level` consistent with provenance, structured `conflict_declaration` (`declared`, `declared_at`, optional `statement`), relationship enums to evidence producer and action owner (`none` | `same_team` | `same_org` | `direct_collaborator` | `unknown`), `required_expertise`, `actual_scope_of_review`, `saw_model_recommendations`, `blinding_condition` (`blinded` | `unblinded` | `not_applicable`).
3. **Legacy `conflict_declared`** remains readable and is kept in sync when the structured declaration is present. Legacy bool alone is **not** sufficient on production or execution-adjacent paths.
4. **Enforcement (fail closed):** production mode and execution-adjacent review modes (`execution_adjacent_approval`, `bounded_execution_grant`) require a complete independence block with conflict declaration present. Wrong reviewer role vs packet `required_review_roles` fails. `unknown` relationships are allowed but recorded. `blinding_condition=blinded` requires `saw_model_recommendations=false` (and the same when packet/policy requires blinded review).
5. **Non-claim:** Independence evidence records attestations and process metadata. It does **not** prove honesty, competence, absence of collusion, or scientific correctness.

## Consequences

- AS-03 mode gates ([ADR-0005](0005-pilot-review-mode-enforcement.md)) assume independence fields exist on authorizing paths; mode 2 additionally requires `blinding_condition=blinded`.
- Threat model and ADR-0001 non-claim (5) are operationalized here.
- Historical decisions without `independence` remain schema-valid for read-only use; production signing and grant verification refuse incomplete blocks.

## Non-claims

Independence blocks do not certify reviewer integrity, scientific judgment, institutional ethics approval, or freedom from pressure. See [ADR-0001](0001-institutional-review-boundaries.md) and [threat_model.md](../threat_model.md).
