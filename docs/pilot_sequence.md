# Institutional Pilot Sequence

Run the first institutional deployment in stages. Do not authorize physical
execution, clinical action, or high-risk biological/chemical workflows during
the initial pilot.

## Stage 1 — Shadow mode

SCOPE creates packets and hypothetical decisions, but cannot authorize tools.

Measure:

- packet completeness
- reviewer comprehension
- review time
- role disagreement
- scope narrowing
- false review triggers

## Stage 2 — Draft-only grants

SCOPE grants draft-only, non-mutating capabilities.

Measure:

- grant verification failures
- expiration behavior
- queue operations
- review burden
- audit completeness

## Stage 3 — Bounded validation

Permit a narrowly bounded validation workflow under PF runtime proof.

Require:

- real identity
- institutional RBAC
- signed decisions
- signed grant
- transactional ledger
- PF certificate
- PCS package
- incident rollback

## Exit criteria

Advance stages only when metrics and security acceptance tests for the current
stage pass. Institutional readiness requires the Definition of Done checklist
in `docs/definition_of_done.md`.
