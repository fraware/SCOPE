# SCOPE-AS-08 CI / gate results

Captured 2026-07-24 on Windows (Python 3.12.10). Live Postgres institutional
profile was **not** required; offline gates are the AS-08 acceptance path.

## Commands run

```powershell
py -3.12 -m pytest tests/test_as08_institutional_pilot_release.py -q
py -3.12 scripts/run_institutional_offline_gates.py
py -3.12 scripts/reconstruct_pilot_chain.py `
  --pilot-dir examples/institutional_pilot_as `
  --institutional-stack
```

## Results

| Gate | Result | Notes |
|------|--------|-------|
| `tests/test_as08_institutional_pilot_release.py` | PASS | 16 tests |
| AS-01..AS-08 adversarial suite | PASS | 89 tests in 28.13s |
| Institutional stack reconstruction | PASS | AS-01..AS-08 steps + checksums |
| Classic `examples/pilot` verify + reconstruct | PASS | 5 scenarios (legacy hash warnings OK) |

Offline gates script final line:

```text
Institutional offline gates PASSED (AS-01..AS-08 + reconstruction)
External still required for production marketing: live IdP, WORM Object Lock,
remote ledger, optional live sibling contracts.
```

## Not run (external)

| Gate | Reason |
|------|--------|
| `scripts/ci.ps1 -Institutional` | Needs `SCOPE_LEDGER_DATABASE_URL` |
| Live IdP / WORM / remote ledger | Out of repo (ADR-0010) |
| `SCOPE_REQUIRE_LIVE_CONTRACTS` sibling tests | Sibling paths not configured |
