# Production Deployment Guide

Reference architecture for institutional SCOPE deployments (v2.1+).

Related: [trusted_boundary.md](trusted_boundary.md), [key_management.md](key_management.md), [identity_assurance.md](identity_assurance.md), [institutional_guide.md](institutional_guide.md).

## Topology

```mermaid
flowchart TB
  IdP[Institutional_IdP_OIDC] --> REST[SCOPE_REST]
  REST --> Policy[Policy_bundle_plus_signed_manifest]
  REST --> Ledger[Postgres_transactional_ledger]
  REST --> Queue[Tenant_isolated_queues]
  PF[PF_Core_enforcer] --> REST
  REST --> PCS[PCS_ingest]
```

| Component | Role |
|-----------|------|
| IdP | OIDC JWKS or static PEM (`SCOPE_OIDC_JWKS_URL` / `SCOPE_OIDC_PUBLIC_KEY_PEM`) |
| SCOPE REST | FastAPI (`uvicorn adapters.generic_rest.server:app`) |
| Ledger | PostgreSQL (`SCOPE_LEDGER_DATABASE_URL` / `SCOPE_POSTGRES_URL`); SQLite only with explicit escape hatch |
| Manifest | Signed authorization manifest verified at engine startup |
| PF / PCS | Sibling enforcer and release ingest |

## Production fail-closed checklist

`SCOPE_PRODUCTION_MODE=true` refuses REST startup unless `production_rest_ready()` passes:

| Requirement | Environment |
|-------------|-------------|
| Trusted IdP | `SCOPE_OIDC_JWKS_URL` **or** `SCOPE_OIDC_PUBLIC_KEY_PEM` (service-identity *name* alone is not enough) |
| Tenant map | `SCOPE_TENANT_POLICY_MAP` or `SCOPE_TENANT_AUTH_MAP` |
| Ledger | `SCOPE_LEDGER_DATABASE_URL` or `SCOPE_POSTGRES_URL` (prefer Postgres). SQLite only if `SCOPE_ALLOW_SQLITE_LEDGER_IN_PRODUCTION=1` |
| Policy | `SCOPE_POLICY_DIR` or `SCOPE_POLICY_BUNDLE_ROOT` including IAL/SAL policy files |
| Artifact store | `SCOPE_ARTIFACT_STORE_ROOT` |
| Issuer keys | `SCOPE_ISSUER_SIGNING_KEY` / `SCOPE_SIGNING_KEY` and/or `SCOPE_ISSUER_PUBLIC_KEY` |
| Signed manifest | `SCOPE_AUTHORIZATION_MANIFEST_PATH` + `SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY` |

Engine construction additionally requires an issuer verifier (loaded from the issuer key env vars), a verified manifest, institutional identity resolver (default directory resolver), and a transactional ledger.

## Startup example

```bash
export SCOPE_PRODUCTION_MODE=true
export SCOPE_OIDC_JWKS_URL=https://idp.example/.well-known/jwks.json
export SCOPE_OIDC_ISSUER=https://idp.example/
export SCOPE_OIDC_AUDIENCE=scope-api
export SCOPE_TENANT_POLICY_MAP='{"lab-a":{"policy_dir":"/etc/scope/policy"}}'
export SCOPE_POLICY_DIR=/etc/scope/policy
export SCOPE_ARTIFACT_STORE_ROOT=/var/scope/artifacts
export SCOPE_LEDGER_BACKEND=postgres
export SCOPE_LEDGER_DATABASE_URL=postgresql://scope:REDACTED@db:5432/scope
export SCOPE_ISSUER_SIGNING_KEY=/etc/scope/keys/issuer.pem
export SCOPE_ISSUER_PUBLIC_KEY=/etc/scope/keys/issuer.pub
export SCOPE_AUTHORIZATION_MANIFEST_PATH=/etc/scope/authorization_manifest.json
export SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY=/etc/scope/policy_signer.pub
export SCOPE_LEDGER_DELIVERY_MODE=fail_closed

uvicorn adapters.generic_rest.server:app --host 0.0.0.0 --port 8080 --workers 4
```

REST decision and session vote endpoints bind the authenticated principal and pass `credential_evidence` into decision submission (WS10).

## Environment template

Copy and fill [env.institutional.example](env.institutional.example). Validate wiring (no live IdP call):

```bash
python scripts/validate_institutional_env.py
python scripts/validate_institutional_env.py --require-production-ready
```

### Dev-only issuer / manifest keys

```bash
# NOT FOR PRODUCTION — generates local Ed25519 PEMs under .scope/dev-keys
python scripts/generate_dev_institutional_keys.py --out-dir .scope/dev-keys --exports
eval "$(python scripts/generate_dev_institutional_keys.py --out-dir .scope/dev-keys --exports)"
```

Sign an authorization manifest with the generated manifest private key, set `SCOPE_AUTHORIZATION_MANIFEST_PATH`, and register the public key in `policy/policy_signing_key_registry.yaml`. Production must use HSM/KMS-backed keys instead.

### Sibling AKTA / PF / PCS checkouts

Local paths (used by tests and `scripts/ci.sh`):

| Env | Purpose |
|-----|---------|
| `PF_CORE_REPO_PATH` | PF-Core checkout |
| `PCS_CORE_REPO_PATH` | PCS checkout |
| `AKTA_REPO_PATH` | AKTA checkout |

Clone into `../siblings/{pf-core,pcs-core,akta}` (or `$SIBLINGS_ROOT`):

```bash
export PF_CORE_REPO=https://github.com/org/pf-core.git
export PCS_CORE_REPO=https://github.com/org/pcs-core.git
export AKTA_REPO=https://github.com/org/akta.git
eval "$(bash scripts/clone_sibling_contracts.sh)"

# PowerShell
$env:PF_CORE_REPO = "https://github.com/org/pf-core.git"
.\scripts\clone_sibling_contracts.ps1
```

Nearby checkouts on a developer machine can be pointed directly, for example:

```bash
export AKTA_REPO_PATH=$HOME/AKTA
export PCS_CORE_REPO_PATH=$HOME/pcs-core
export PF_CORE_REPO_PATH=$HOME/provability-fabric-core   # or the pf-core subtree
```

## Institutional CI profile

```bash
# Local (Postgres required)
export SCOPE_LEDGER_DATABASE_URL=postgresql://scope:scope@localhost:5432/scope
bash scripts/ci.sh --institutional

# PowerShell
$env:SCOPE_LEDGER_DATABASE_URL = "postgresql://scope:scope@localhost:5432/scope"
.\scripts\ci.ps1 -Institutional
```

GitHub Actions job `institutional` starts a Postgres 16 service container and runs the same profile. Org/repo **variables** (not secrets):

| Var | Purpose |
|-----|---------|
| `SCOPE_REQUIRE_LIVE_CONTRACTS` | Fail-closed if PF/PCS/AKTA sibling paths missing after checkout step |
| `PF_CORE_REPO` / `PCS_CORE_REPO` / `AKTA_REPO` | Clone URLs for sibling checkouts (canonical) |
| `PF_CORE_REPO_CLONE_URL` / `PCS_CORE_REPO_CLONE_URL` / `AKTA_REPO_CLONE_URL` | Clearer aliases for the same clone URLs |
| `PF_CORE_REPO_PATH` / `PCS_CORE_REPO_PATH` / `AKTA_REPO_PATH` | Pre-mounted paths (self-hosted runners) |

When `SCOPE_REQUIRE_LIVE_CONTRACTS=true`, the checkout step fails if any sibling lacks both a clone URL and a path var. Production IdP JWKS, issuer PEMs, and Postgres passwords are **deploy secrets**, not CI org vars for this job.

Release branches also run fail-closed `pip-audit --strict` via the `dependency-audit` job.

## Hardening

- Terminate TLS at load balancer; never expose signing keys to REST clients
- Prefer OIDC JWTs over legacy `SCOPE_API_KEY` (disabled in production unless `SCOPE_ALLOW_LEGACY_API_KEY=1`)
- Rate-limit REST endpoints at reverse proxy
- Protect queue and session directories with filesystem ACLs
- Monitor outbox dead-letters and `ledger_delivery_failure_count` in quality reports

## Verification

```bash
scope quality report --ledger-backend postgres --out /tmp/quality.json
python scripts/verify_pilot_fixtures.py
pytest tests/test_production_rest_startup.py -v
```
