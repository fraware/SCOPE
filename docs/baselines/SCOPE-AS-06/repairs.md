# SCOPE-AS-06 repairs

No pre-existing test failures were repaired for this PR. Work is additive:

1. New schemas and `scope/outcome_feedback.py`
2. Engine append APIs (ledger events only)
3. Additive `HASH_FIELDS` entries (`outcome_hash`, `reflection_hash`) in the contracts wheel
4. Count-only quality hooks for stable AS-07 event consumption
