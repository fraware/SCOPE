# SCOPE-AS-02 baseline notes

Principal contract: versioned `reviewer.independence` on decisions; production and execution-adjacent paths require conflict declaration inside the signed payload (ADR-0004).

- Migration: [../../migration_reviewer_independence.md](../../migration_reviewer_independence.md)
- ADR: [../../adr/0004-reviewer-independence-evidence.md](../../adr/0004-reviewer-independence-evidence.md)
- Repairs that unblocked this work: [repairs.md](repairs.md)

New tests: `tests/test_as02_reviewer_independence.py` (offline, deterministic).
Fixtures: `tests/fixtures/independence/`.
