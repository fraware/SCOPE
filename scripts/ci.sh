#!/usr/bin/env bash
set -euo pipefail

# Local CI gates (no live AKTA/PF/PCS/S3 Object Lock/remote ledger required by default).
# Institutional profile: live Postgres + optional sibling-repo live contracts.
#
# Usage:
#   bash scripts/ci.sh                  # local unit gates
#   bash scripts/ci.sh --institutional  # require Postgres + run live_* tests
#   SCOPE_CI_PROFILE=institutional bash scripts/ci.sh
#
# Institutional env (document / GitHub Actions vars+secrets):
#   SCOPE_LEDGER_DATABASE_URL or SCOPE_POSTGRES_URL
#   PF_CORE_REPO_PATH, PCS_CORE_REPO_PATH, AKTA_REPO_PATH (when live contracts required)
#   Clone URL org vars: PF_CORE_REPO|PF_CORE_REPO_CLONE_URL (same for PCS/AKTA)
#   SCOPE_REQUIRE_LIVE_CONTRACTS=true|institutional (fail-closed sibling repos)
#   See docs/env.institutional.example and scripts/clone_sibling_contracts.sh

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PROFILE="${SCOPE_CI_PROFILE:-local}"
for arg in "$@"; do
  case "$arg" in
    --institutional|institutional)
      PROFILE="institutional"
      ;;
    --local|local)
      PROFILE="local"
      ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
  esac
done
export SCOPE_CI_PROFILE="$PROFILE"

python -m pip install --upgrade pip setuptools wheel

# Install contracts from the monorepo path (declared pin remains ==2.2.0).
# Editable path keeps require_action_chain_id / institutional validators in sync
# with in-repo source; release tags must still pin the published wheel hash.
# Stale site-packages wheels without AS kwargs fail closed via
# scripts/check_contracts_as_coherence.py (also run by offline gates).
python -m pip install -e "./scientific-authorization-contracts"
if [[ "$PROFILE" == "institutional" ]]; then
  python -m pip install -e ".[dev,postgres]"
else
  python -m pip install -e ".[dev]"
fi

python scripts/check_contracts_as_coherence.py
ruff check scope tests evals adapters
mypy scope
# Unit suite: exclude live_contract / live_postgres markers (env-dependent).
pytest -m "not live_contract and not live_postgres"
python scripts/check_authorization_schema_drift.py
python scripts/check_no_duplicate_envelope_algebra.py
python scripts/check_clean_venv_imports.py
python evals/run_review_cases.py --extended
python scripts/verify_pilot_fixtures.py
python scripts/reconstruct_pilot_chain.py
# Institutional offline gates (AS-01..AS-08 + full-stack fixture; no Postgres).
python scripts/run_institutional_offline_gates.py

# Optional dependency scan when pip-audit is available.
# Fail-closed on release branches; advisory elsewhere.
if python -c "import pip_audit" >/dev/null 2>&1; then
  if [[ "${GITHUB_REF:-}" == refs/heads/release/* ]] || [[ "${GITHUB_BASE_REF:-}" == release/* ]]; then
    pip-audit --strict
  else
    pip-audit || true
  fi
elif [[ "${GITHUB_REF:-}" == refs/heads/release/* ]] || [[ "${GITHUB_BASE_REF:-}" == release/* ]]; then
  python -m pip install pip-audit
  pip-audit --strict
fi

if [[ "$PROFILE" != "institutional" ]]; then
  # Non-institutional: optional live contracts only when explicitly required.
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
  exit 0
fi

# --- Institutional profile ---
export SCOPE_REQUIRE_LIVE_POSTGRES="${SCOPE_REQUIRE_LIVE_POSTGRES:-true}"

DSN="${SCOPE_LEDGER_DATABASE_URL:-${SCOPE_POSTGRES_URL:-}}"
if [[ -z "$DSN" ]]; then
  echo "Institutional CI requires SCOPE_LEDGER_DATABASE_URL or SCOPE_POSTGRES_URL" >&2
  exit 1
fi
export SCOPE_LEDGER_DATABASE_URL="$DSN"
export SCOPE_LEDGER_BACKEND="${SCOPE_LEDGER_BACKEND:-postgres}"

echo "Running live Postgres ledger / outbox tests..."
pytest -m live_postgres -v

# Live sibling-repo contracts: fail-closed when required; otherwise run if paths exist.
if [[ "${SCOPE_REQUIRE_LIVE_CONTRACTS:-}" == "true" || "${SCOPE_REQUIRE_LIVE_CONTRACTS:-}" == "1" || "${SCOPE_REQUIRE_LIVE_CONTRACTS:-}" == "institutional" ]]; then
  missing=0
  for var in PF_CORE_REPO_PATH PCS_CORE_REPO_PATH AKTA_REPO_PATH; do
    if [[ -z "${!var:-}" || ! -d "${!var}" ]]; then
      echo "SCOPE_REQUIRE_LIVE_CONTRACTS requires ${var} to point at a sibling repository" >&2
      missing=1
    fi
  done
  if [[ "$missing" -ne 0 ]]; then
    exit 1
  fi
  pytest tests/test_live_contracts.py -m live_contract -v
elif [[ -n "${PF_CORE_REPO_PATH:-}" || -n "${PCS_CORE_REPO_PATH:-}" || -n "${AKTA_REPO_PATH:-}" ]]; then
  echo "Running available live contract tests (sibling paths set; not fail-closed)..."
  pytest tests/test_live_contracts.py -m live_contract -v
else
  echo "Skipping live PF/PCS/AKTA contracts (set sibling *_REPO_PATH and optionally SCOPE_REQUIRE_LIVE_CONTRACTS=true)."
fi
