# SCOPE-AS-07 repairs

Consumer updates for `report_version` 3.0 structured rates and hashed `by_reviewer` keys:

1. Structured rate objects replace bare floats in `scope/quality.py`
2. Reviewer aggregates hash ids (`hash_reviewer_id`)
3. Existing quality / REST / live-contract assertions updated to read `rate` / hashed keys
4. Additive `decision_type` on `reviewer_vote_recorded` metadata for concordance
5. `tests/test_quality_metrics_complete.py` residual-block / runtime-violation cases converted to ledger fixtures (avoid institutional grant-context requirements unrelated to aggregate math)
