# SCOPE-AS-00 CI results summary

Captured against git rev `8e0c9da1f96447660f7bec75bb2489ba3910882f` using Python 3.12.10.

Toolchain at gate run: ruff 0.11.2, mypy 1.17.1, pytest 8.2.0; packages `scope-protocol==2.2.0`, `scientific-authorization-contracts==2.2.0`.

## Full `scripts/ci.ps1` / `scripts/ci.sh` equivalent

| Step | Result | Notes |
|------|--------|-------|
| `ruff check scope tests evals adapters` | FAIL | Pre-existing on `main` (GitHub Actions run 30077249761 fails here before later gates). ~43–48 lint findings (unused imports, I001, E501, B017). |
| `mypy scope` | FAIL | Pre-existing: 15 errors across 9 files (envelope type aliases, Mapping invariance, `no-any-return`, etc.). |
| `pytest -m "not live_contract and not live_postgres"` | FAIL | Pre-existing fixture/context skew vs SCOPE 2.2 fail-closed grant context. **545 passed, 35 failed**, 1 skipped, 7 deselected (~207s). |
| `check_authorization_schema_drift.py` | PASS | |
| `check_no_duplicate_envelope_algebra.py` | PASS | |
| `check_clean_venv_imports.py` | PASS | |
| `evals/run_review_cases.py --extended` | FAIL | 9/23 passed; failures dominated by `insufficient_review_context: missing project_id` (+ sometimes `protocol_version`). |
| `verify_pilot_fixtures.py` | PASS | All 5 pilot fixtures verified. |
| ADR doc/link check (AS-00) | PASS | ADR-0000/0001/0002 referenced from README and `definition_of_done.md`; five pilot modes present in ADR-0001. |

Machine-readable copy: `ci_results.json`.

## Pytest failure themes (pre-existing; not introduced by AS-00)

AS-00 changed docs/ADR/baseline only; no `scope/`, `schemas/`, or contracts production code was modified.

Observed failure clusters:

1. **`insufficient_review_context: missing project_id` / `protocol_version`** — grant issuance fail-closed under 2.2 invariants; many evals and session/grant tests still omit bound context.
2. **Envelope schema / vocabulary skew** — e.g. `allowed_tools` not array; unknown `responsibility_ceiling: R3_operational_control`.
3. **Institutional identity tenant mismatch** — reviewer tenant `default` vs expected `lab-a`.
4. **Optional AKTA interop** — `ModuleNotFoundError: No module named 'akta'` when sibling AKTA is absent (fail-closed runner behavior).

## Institutional profile

`.\scripts\ci.ps1 -Institutional` not run (requires `SCOPE_LEDGER_DATABASE_URL` / Postgres). Not required for SCOPE-AS-00.

## GitHub Actions corroboration

Latest `main` CI at baseline tip (`test: add SCOPE 2.2 protocol-draft acceptance suite`, run `30077249761`) **failed at ruff**, matching local lint failure. Pytest/evals red status is therefore a local full-gate observation beyond what remote CI reached.
