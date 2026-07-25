# SCOPE-AS-04 baseline notes

Principal contract: institutional grant binding tighten — action chain + frozen artifact digests, environment, absolute expiration, usage budget, revocation provenance, no finalize-time scope expansion (ADR-0006).

- Migration: [../../migration_grant_hardening.md](../../migration_grant_hardening.md)
- ADR: [../../adr/0006-institutional-grant-hardening.md](../../adr/0006-institutional-grant-hardening.md)
- Release notes (shared wheel): [../../scope_2_2_release_notes.md](../../scope_2_2_release_notes.md)
- Repairs that unblocked this work: [repairs.md](repairs.md)

New tests: `tests/test_as04_grant_hardening.py` (offline, deterministic).
Helpers: `tests/grant_hardening_helpers.py`.
Policy: `policy/revocation_policy.yaml`.
Runtime module: `scope/grant_hardening.py`.
