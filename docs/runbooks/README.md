# Institutional runbooks (SCOPE-AS-08)

Operator-facing procedures for the institutional pilot release. These runbooks
document **in-repo** gates and operator steps. Live IdP, WORM Object Lock, and
remote ledger services remain **external** and are called out explicitly.

| Runbook | Purpose |
|---------|---------|
| [deployment.md](deployment.md) | Deploy reference stack; offline vs institutional CI |
| [identity.md](identity.md) | IdP / IAL / RBAC wiring and fail-closed checks |
| [key_management.md](key_management.md) | Issuer, reviewer registry, manifest signing keys |
| [review_operations.md](review_operations.md) | Packet freeze → grant → consume → outcome ops |
| [incident_revoke.md](incident_revoke.md) | Revocation, compromise, and incident response |

## Offline institutional gates (no live Postgres required)

Prefer these when validating AS-01..AS-08 on a laptop or PR check without
Postgres / sibling AKTA-PF-PCS checkouts:

```bash
python scripts/run_institutional_offline_gates.py
```

Equivalent PowerShell:

```powershell
py -3.12 scripts/run_institutional_offline_gates.py
```

What that gate runs:

1. Adversarial suite `tests/test_as01_*.py` … `tests/test_as08_*.py`
2. Full-stack reconstruction of `examples/institutional_pilot_as/`
3. Fixture checksum / schema verification for that scenario

Full local CI (still offline for live markers): `bash scripts/ci.sh` or
`.\scripts\ci.ps1`. Institutional profile with live Postgres remains optional:
`bash scripts/ci.sh --institutional` when `SCOPE_LEDGER_DATABASE_URL` is set.

## Claim boundary

Runbooks describe custody of human review authority and bounded grants. They do
**not** claim scientific correctness, live IdP certification, WORM retention, or
remote ledger authority. See [ADR-0001](../adr/0001-institutional-review-boundaries.md)
and [ADR-0010](../adr/0010-institutional-pilot-release-boundaries.md).
