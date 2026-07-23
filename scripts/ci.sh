#!/usr/bin/env bash
set -euo pipefail

# Local CI gates (no live AKTA/PF/PCS/S3 Object Lock/remote ledger required).
# Live institutional contracts run only when SCOPE_REQUIRE_LIVE_CONTRACTS is set
# and sibling repo paths are present — see the live-ecosystem GitHub Actions job.

python -m pip install --upgrade pip setuptools wheel
pip install -e ".[dev]"
ruff check scope tests evals adapters
mypy scope
# Unit suite: exclude live_contract markers (sibling-repo dependent).
pytest -m "not live_contract"
python scripts/check_authorization_schema_drift.py
python evals/run_review_cases.py --extended
python scripts/verify_pilot_fixtures.py
python scripts/reconstruct_pilot_chain.py

# Optional dependency scan when pip-audit is available (non-fatal if missing).
if python -c "import pip_audit" >/dev/null 2>&1; then
  pip-audit || true
fi

# Institutional profile: fail if live contracts required but sibling repos missing.
if [[ "${SCOPE_REQUIRE_LIVE_CONTRACTS:-}" == "true" || "${SCOPE_REQUIRE_LIVE_CONTRACTS:-}" == "1" || "${SCOPE_REQUIRE_LIVE_CONTRACTS:-}" == "institutional" ]]; then
  missing=0
  for var in PF_CORE_REPO_PATH PCS_CORE_REPO_PATH AKTA_REPO_PATH; do
    if [[ -z "${!var:-}" || ! -d "${!var}" ]]; then
      echo "Institutional profile requires ${var} to point at a sibling repository" >&2
      missing=1
    fi
  done
  if [[ "$missing" -ne 0 ]]; then
    exit 1
  fi
  pytest tests/test_live_contracts.py -m live_contract -v
fi
