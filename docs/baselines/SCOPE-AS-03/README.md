# SCOPE-AS-03 baseline notes

Principal contract: first-class `review_mode` with hard grant issuance rules (ADR-0005).

- Migration: [../../migration_review_mode.md](../../migration_review_mode.md)
- ADR: [../../adr/0005-pilot-review-mode-enforcement.md](../../adr/0005-pilot-review-mode-enforcement.md)
- Pilot sequence (modes + stages): [../../pilot_sequence.md](../../pilot_sequence.md)
- Repairs that unblocked this work: [repairs.md](repairs.md)

New tests: `tests/test_as03_pilot_modes.py` (offline, deterministic).
Policy table: `policy/review_mode_grant_policy.yaml`.
