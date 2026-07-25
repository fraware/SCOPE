# SCOPE-AS-06 baseline notes

Principal contract: outcomes and reflections are append-only; original decision/grant bytes immutable (ADR-0008).

- Migration: [../../migration_outcome_feedback.md](../../migration_outcome_feedback.md)
- ADR: [../../adr/0008-outcome-feedback-append-only.md](../../adr/0008-outcome-feedback-append-only.md)
- Repairs: [repairs.md](repairs.md)

New tests: `tests/test_as06_outcome_feedback.py` (offline, deterministic).
Module: `scope/outcome_feedback.py`.
Schemas: `schemas/scope_outcome_link.schema.json`, `schemas/scope_reviewer_reflection.schema.json`.
Engine APIs: `ScopeEngine.append_outcome_link`, `ScopeEngine.append_reviewer_reflection`.
Quality hooks: `iter_outcome_link_events` / `iter_reviewer_reflection_events`; calibration rates in SCOPE-AS-07.
