# Migration: pilot review_mode (SCOPE-AS-03)

## Summary

SCOPE-AS-03 adds first-class `review_mode` on packet, session, queue entry, and decision, with fail-closed grant gates (ADR-0005).

## Modes

| Mode | Grant issuance |
|------|----------------|
| `retrospective_simulated` | Blocked; decisions `non_authorizing` |
| `prospective_blinded_shadow` | Blocked; requires `blinding_condition=blinded` |
| `read_only_operational` | Blocked; production default when unset |
| `execution_adjacent_approval` | Allowed for non-execution families under ceiling policy |
| `bounded_execution_grant` | Full institutional grant path |

## Defaults

| Context | Unset `review_mode` |
|---------|---------------------|
| `SCOPE_PRODUCTION_MODE` | Treat / stamp as `read_only_operational` (no silent grants) |
| Development | Field may be omitted; grant path allows legacy unset (dev only) |

## Compatibility

- Historical packets/decisions without `review_mode` remain schema-valid (`additionalProperties` / optional enum).
- New writers should set an explicit mode. Production create stamps `read_only_operational` when unset.
- Escalating from shadow to mode 5: `revise_packet(..., review_mode="bounded_execution_grant")` then re-review; do not replay shadow decisions.

## Policy table

`policy/review_mode_grant_policy.yaml` defines mode-4 allowlist and `max_responsibility_ceiling`. Built-in defaults exclude `execution`; YAML may only tighten.

## Rollback

Revert this change set. Do not rewrite historical ledger rows. Unset production default must not be changed to grant-enabling without a new ADR.

## Explicit non-claims

Mode labels do not certify scientific truth or replace AKTA/PF/PCS boundaries (ADR-0001).
