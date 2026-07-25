# SCOPE-AS-04 CI / test repairs

Repairs required so institutional grant bindings do not break existing signed-grant paths:

1. **Signed / institutional grant tests** must supply approved envelopes with:
   - `environment.tenant_id`, `project_id`, `institution_id`
   - `expiration.absolute_expiration` (ISO-8601 UTC)
2. Shared helper: `tests/grant_hardening_helpers.py` (`institutional_approval` / `institutional_envelope_dict`).
3. Files updated for that reason include:
   - `tests/test_production_signing.py`
   - `tests/test_as01_packet_freeze.py`
   - `tests/test_as03_pilot_modes.py`
   - `tests/test_grant_finalizer.py`
   - `tests/test_grant_finalizer_immutability.py`
   - `tests/test_grant_schema_profiles.py`
   - `tests/test_ws6_session_resolution.py`
   - `tests/test_p0e_vote_supersession_and_exclusion.py`
   - `tests/test_p0_protocol_modification_acceptance.py`
   - `tests/test_scope_2_2_acceptance.py`
4. **Contracts:** editable in-repo `scientific-authorization-contracts` must be importable so `require_artifact_digests` and `institution_id` environment field are visible (same pattern as AS-01).
5. Adding `policy/revocation_policy.yaml` changes authorization manifest hashes; tests that rebuild policy dirs via `shutil.copytree(POLICY, ...)` pick up the new file automatically.
6. Runtime acceptance helpers (`test_p0_protocol_modification_acceptance`, `test_scope_2_2_acceptance`) must include `institution_id` in `RuntimeActionContext.environment` once grants bind it; otherwise preflight returns `insufficient_runtime_context`.

No monetary budget fields were introduced. Atomic consume / idempotency paths were not rewritten—only alias resolution via `usage_budget.max_uses` and adversarial coverage.
