# Migration: institutional grant hardening (SCOPE-AS-04)

## Summary

Production and institutional grants bind action chain, frozen-packet artifact digests, environment (tenant/project/institution), absolute expiration, optional usage budget, and revocation provenance. Scope must not expand at finalize relative to the approved envelope.

## Bindings

| Binding | Location | Rule |
|---------|----------|------|
| `action_chain_id` | `grant.source` | UUID4 required |
| `artifact_digests` | `grant.source` | Full map copied from frozen packet after verify |
| Environment | `authorization_envelope.environment` | Non-empty `tenant_id`, `project_id`, `institution_id` on institutional profile |
| Absolute expiration | `grant.expiration.absolute_expiration` | Required ISO-8601 UTC on institutional profile |
| `expires_after` | `grant.expiration.expires_after` | Event triggers (vocabulary in contracts); does not replace absolute expiration institutionally |
| `usage_budget` | `grant.constraints` (optional) | `max_uses` required when present; optional `max_effects`; no monetary fields |
| Cardinality | envelope `maximum_uses` / `single_use` | Unchanged primary cardinality |
| Revocation | `provenance.revocation_policy_id`, `provenance.ledger_revoke_path` | From `policy/revocation_policy.yaml` |

## `expires_after` triggers

Recognized event names live in `scientific-authorization-contracts` vocabulary `expiration_events` (e.g. `protocol_version_change`, `policy_version_change`, `tool_registry_change`, `grant_revocation`). Runtime expiration checks remain in `scope/expiration.py`. Institutional grants still require `absolute_expiration` in addition to any triggers.

## Contracts wheel

Additive schema/validator changes ship in the shared `scientific-authorization-contracts` sources consumed by SCOPE and AKTA:

- `source.artifact_digests`
- `environment.institution_id`
- `validate_source_block(..., require_artifact_digests=...)`
- Institutional profile required fields for chain digests, absolute expiration, revocation provenance

**Release requirement:** SCOPE and AKTA must pin the same contracts wheel (same version + content hash). Do not mix an older AKTA wheel with a SCOPE tree that expects AS-04 source validators. See [scope_2_2_release_invariant.md](scope_2_2_release_invariant.md) and [akta_2_2_coordination.md](akta_2_2_coordination.md).

## Compatibility

- **Development (unsigned) grants:** still validate under the development profile; writers always bind `action_chain_id` + `artifact_digests` from freeze-profile packets.
- **Institutional (signed) grants:** fail closed without absolute expiration, institution/tenant/project environment, revocation provenance, and digest bindings.
- **Legacy fixtures:** historical grants without new fields remain read-only; do not rewrite ledger rows.

## Rollback

Revert AS-04 writers and institutional profile required fields. Do not strip `artifact_digests` from already-issued grants. Keep contracts wheel pin synchronized with AKTA when rolling back.

## Explicit non-claims

Bindings record custody and authorization limits. They do not certify science, replace AKTA, or provide WORM/IdP guarantees.
