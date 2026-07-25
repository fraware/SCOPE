# SCOPE-AS-00 baseline evidence

Institutional hardening baseline: ADR tree + contract freeze inventory. **No production behavior change** in this work item.

## Git revision

```text
8e0c9da1f96447660f7bec75bb2489ba3910882f
```

Command: `git rev-parse HEAD`

Tip commit subject at capture: `test: add SCOPE 2.2 protocol-draft acceptance suite`

## Toolchain

Declared support (from `pyproject.toml`): **Python 3.10–3.12**.

| Tool | Version (Python 3.12.10 env used for gates) | Notes |
|------|-----------------------------------------------|-------|
| Python | 3.12.10 | Primary baseline interpreter (`py -3.12`) |
| ruff | 0.15.10 | `pip show ruff` |
| mypy | 1.17.1 | `pip show mypy` |
| pytest | 8.2.0 | `pip show pytest` |

Also observed on PATH default (not used for gate recording): Python 3.13.11 with ruff 0.11.2 / mypy 1.15.0 / pytest 8.3.5. SCOPE does not claim 3.13 support; gates below use 3.12.

Package versions under test:

| Package | Version |
|---------|---------|
| `scope-protocol` | 2.2.0 |
| `scientific-authorization-contracts` | 2.2.0 |

Contracts wheel pin identity: `docs/release_identity/scientific-authorization-contracts-2.2.0.json` (wheel SHA-256 `517a8a7ec608bfcee29cca7376908395995d8c3a4d2707de253bbafb695a6051`).

## Commands run

Local institutional-off gates (equivalent to `scripts/ci.ps1` body without `-Institutional`):

```powershell
py -3.12 -m pip install --upgrade pip setuptools wheel
py -3.12 -m pip install --editable "./scientific-authorization-contracts"
py -3.12 -m pip install --editable ".[dev]"
py -3.12 -m ruff check scope tests evals adapters
py -3.12 -m mypy scope
py -3.12 -m pytest -m "not live_contract and not live_postgres"
py -3.12 scripts/check_authorization_schema_drift.py
py -3.12 scripts/check_no_duplicate_envelope_algebra.py
py -3.12 scripts/check_clean_venv_imports.py
py -3.12 evals/run_review_cases.py --extended
py -3.12 scripts/verify_pilot_fixtures.py
```

Alternate one-shot: `.\scripts\ci.ps1` with `python` resolved to 3.12.

Institutional profile (`.\scripts\ci.ps1 -Institutional`) was **not** required for SCOPE-AS-00 and was not run (needs `SCOPE_LEDGER_DATABASE_URL`).

## Result summary

See [`ci_results.md`](ci_results.md) and [`ci_results.json`](ci_results.json).

- Schema drift, duplicate-algebra, clean-venv, pilot fixtures, ADR doc refs: **PASS**
- Full `ci.ps1` gate chain: **not green** — pre-existing `ruff` / `mypy` / pytest / extended-eval failures on tip of `main` (documented; not repaired in AS-00)

## Pre-existing failures repaired

None. See [`repairs.md`](repairs.md) for blockers handed to SCOPE-AS-01.
