# Migration: runtime evidence export (SCOPE-AS-05)

## Summary

Runtime use is reconstructable from stable audit events. New ledger subtypes carry chain identity and optional PF/PCS refs. Atomic consume writes `runtime_consume` (legacy `grant_used` rows remain valid). OVK stays out-of-repo; PF-Core remains the in-repo predicate layer.

## Event subtypes

| `event_type` | Role |
|--------------|------|
| `runtime_preflight` | Non-consuming evaluation |
| `runtime_consume` | Atomic consume (idempotency key, remaining authority, allow/block) |
| `runtime_blocked` | Canonical block / violation (replaces new `runtime_violation` writes) |
| `revocation_status_observed` | Revoke / supersede / expire observation at check time |

Payload schema: `schemas/runtime_evidence_event.schema.json` (`schema_version`: `scope-runtime-evidence-v1`).

## Compatibility

- Counters accept both `grant_used` and `runtime_consume`.
- Metrics count `runtime_blocked` plus legacy `runtime_violation` / `runtime_scope_violation*`.
- Policy file `policy/runtime_evidence_policy.yaml` defaults `require_preflight_before_consume: false`.

## Reconstruction

```bash
python scripts/reconstruct_pilot_chain.py --pilot-dir tests/fixtures/runtime_evidence --runtime-only
```

## Rollback

Stop writing new subtypes; leave historical rows intact. Revert PF/PCS chain-ref fields only for writers; do not strip digests from existing exports.
