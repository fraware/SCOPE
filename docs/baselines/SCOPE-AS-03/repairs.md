# SCOPE-AS-03 CI / test repairs

Repairs required so AS-03 mode gates do not break existing production grant paths:

1. **Production grant success tests** must create packets with
   `review_mode="bounded_execution_grant"`. Production unset now stamps /
   resolves to `read_only_operational`, which correctly blocks grants.
2. Files updated for that reason include:
   - `tests/test_production_signing.py`
   - `tests/test_p0e_vote_supersession_and_exclusion.py`
   - `tests/test_ws6_session_resolution.py`
   - `tests/test_as01_packet_freeze.py` (grant source binding test)
   - `tests/test_akta_review_command.py` (production path: `--review-mode` + independence reviewer)
3. Mode-5 packets also trigger AS-02 independence enforcement outside production;
   session tests now use `independence_reviewer`.
4. Pre-existing summary schema skew: grant `allowed_tools` may be a tuple;
   `scope/akta_review.py` `_write_completed_summary` now coerces to `list(...)`
   so `scope_akta_review_summary.schema.json` validation succeeds (needed for
   mode-5 `akta review` production path). `test_akta_review_command_happy_path`
   using `protocol_drift` may still fail for other fixture reasons outside AS-03.

No schema hash or lockfile repairs were required beyond additive enum fields.
