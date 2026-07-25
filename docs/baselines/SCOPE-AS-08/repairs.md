# SCOPE-AS-08 repairs

No production semantic repairs were required beyond packaging/documentation for
the pilot release.

Fixture builder notes:

- Independence `identity_assurance_level` must match decision provenance when
  set; the builder omits an explicit IAL override and lets the engine attach the
  consistent block (same pattern as AS-05/AS-06 tests).
- Windows SQLite file locks: builder closes the ledger before removing the
  ephemeral `_build/` directory (`ignore_errors=True` fallback).
- Private keys are not committed; seeds are documented under
  `examples/institutional_pilot_as/keys/SEEDS.md`.

## Post-AS-08 quality / gap closure (release readiness)

Repairs applied so offline institutional gates cannot silently run against a
stale contracts wheel, and so claim maps include AS-02:

| Item | Why |
|------|-----|
| `scripts/check_contracts_as_coherence.py` + gate/CI wiring | Fail closed when site-packages 2.2.0 lacks `require_action_chain_id` / `institution_id` / outcome HASH_FIELDS |
| `scripts/check_clean_venv_imports.py` | Exercise mode-5 + independence + institutional envelope (absolute_expiration, institution_id) instead of pre-AS grant shape |
| `acceptance_mapping.json` + DoD + reconstruct required keys | Include `reviewer_independence_evidence` → AS-02 |
| AS-introduced mypy casts / `Sequence` on preflight evidence | Tighten types in packet_finalizer, outcome_feedback, runtime_evidence |

Still deferred (pre-existing AS-00 hygiene; not green-washed):

- Full `ruff check` / `mypy scope` baseline debt outside AS modules
- Extended evals fixture skew
- Live IdP / WORM / remote ledger / sibling live contracts
