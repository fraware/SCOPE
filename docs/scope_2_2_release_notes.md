# SCOPE 2.2 Closed-Loop Authorization — Release Notes (draft)

## Summary

SCOPE 2.2 makes SCOPE the sole issuer/enforcer of machine-verifiable scientific authorization grants, sharing one contracts wheel with AKTA.

## Highlights

- Contracts package `2.2.0` with `grant` / `status` / `manifest` modules and covers-based operation DAGs
- Fully immutable grants (`FinalizedGrant`, `CanonicalGrantBytes`) and complete source-chain hash bindings
- Shared signed `scientific-authorization-manifest-v1`
- Signed grant-status attestations (`scope-grant-status-v1`)
- Lifecycle: `exhausted` replaces `used`/`consumed`; idempotency domain `(tenant, grant, key, action_hash)`
- Fail-closed mandatory controls with `control_evidence`; no fabricated issuance context
- Split preflight vs authorize-and-consume APIs; clean-wheel packaging; mandatory AKTA interop runner on release tags

## Upgrade notes

See `docs/migration_2.2.md` and `docs/scope_2_2_release_invariant.md`.
