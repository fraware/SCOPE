# Runbook: Deployment (institutional pilot)

## Purpose

Bring up a reference SCOPE deployment for pilot modes, with fail-closed
production gates when `SCOPE_PRODUCTION_MODE=true`.

## Preconditions

- Python 3.10–3.12
- Policy bundle under `SCOPE_POLICY_DIR` (or repo `policy/`)
- Issuer + authorization-manifest keys (see [key_management.md](key_management.md))
- Transactional ledger: Postgres preferred; SQLite only with explicit escape hatch

## Steps

1. Install:

   ```bash
   pip install -e "./scientific-authorization-contracts"
   pip install -e ".[dev]"          # offline / SQLite
   # pip install -e ".[dev,postgres]"  # when using Postgres
   ```

2. Copy [env.institutional.example](../env.institutional.example) and fill values.
   Validate without calling a live IdP:

   ```bash
   python scripts/validate_institutional_env.py
   ```

3. Offline readiness (recommended first):

   ```bash
   python scripts/run_institutional_offline_gates.py
   ```

4. Start REST only after `production_rest_ready` requirements are met (IdP JWKS
   or static PEM, tenant map, ledger DSN, issuer keys, signed manifest). See
   [production_deployment.md](../production_deployment.md).

5. Reconstruct the AS-08 fixture independently:

   ```bash
   python scripts/reconstruct_pilot_chain.py \
     --pilot-dir examples/institutional_pilot_as \
     --institutional-stack
   ```

## External gaps (not closed by this runbook)

| Gap | Status |
|-----|--------|
| Live institutional IdP / JWKS | External |
| Live AWS Object Lock WORM | External |
| Live remote ledger service | External |
| Live sibling AKTA/PF/PCS contract repos | Optional; fail-closed when `SCOPE_REQUIRE_LIVE_CONTRACTS` |

## Rollback

- Disable production mode; keep ledger append-only (do not rewrite history).
- Revoke active grants per [incident_revoke.md](incident_revoke.md).
- Re-deploy prior signed policy/manifest pair; do not mutate frozen packets or
  signed decisions.
