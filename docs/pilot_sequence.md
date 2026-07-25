# Institutional Pilot Sequence

Run the first institutional deployment in stages. Do not authorize physical
execution, clinical action, or high-risk biological/chemical workflows during
the initial pilot.

Runtime enforcement uses the first-class `review_mode` enum (ADR-0005). The
stage narrative below is **deployment guidance**; each stage maps onto one or
more modes.

## Modes (enforced)

| Mode | Name | Grant issuance |
|------|------|----------------|
| 1 | `retrospective_simulated` | Blocked; hypothetical `non_authorizing` decisions only |
| 2 | `prospective_blinded_shadow` | Blocked; requires blinded independence |
| 3 | `read_only_operational` | Blocked; production default when unset |
| 4 | `execution_adjacent_approval` | Non-execution families under responsibility ceiling |
| 5 | `bounded_execution_grant` | Full institutional grant path |

Unset `review_mode` under `SCOPE_PRODUCTION_MODE` resolves to
`read_only_operational` — never silent grant enablement.

## Stage 1 — Shadow mode (modes 1–2)

SCOPE creates packets and hypothetical decisions, but cannot authorize tools.
Use `retrospective_simulated` or `prospective_blinded_shadow`.

Measure:

- packet completeness
- reviewer comprehension
- review time
- role disagreement
- scope narrowing
- false review triggers

## Stage 2 — Draft-only grants (modes 3–4)

Mode 3 remains non-authorizing (observation). Mode 4
(`execution_adjacent_approval`) permits grants only for non-execution /
draft-adjacent families under the policy ceiling
(`policy/review_mode_grant_policy.yaml`).

Measure:

- grant verification failures
- expiration behavior
- queue operations
- review burden
- audit completeness

## Stage 3 — Bounded validation (mode 5)

Permit a narrowly bounded validation workflow under PF runtime proof with
`bounded_execution_grant`.

Require:

- real identity
- institutional RBAC
- signed decisions
- signed grant
- transactional ledger
- PF certificate
- PCS package
- incident rollback

Shadow artifacts must not be replayed into mode 5: revise the packet
(`content_revision`) with the new mode and re-review against the new
`packet_hash`.

## Exit criteria

Advance stages only when metrics and security acceptance tests for the current
stage pass. Institutional readiness requires the Definition of Done checklist
in [definition_of_done.md](definition_of_done.md). Live IdP, WORM Object Lock,
and remote ledger remain external even when offline gates are green.

## Offline verification

```bash
python scripts/run_institutional_offline_gates.py
python scripts/reconstruct_pilot_chain.py \
  --pilot-dir examples/institutional_pilot_as \
  --institutional-stack
```

Operator procedures: [runbooks/](runbooks/). Claim boundary:
[ADR-0010](adr/0010-institutional-pilot-release-boundaries.md). Migration:
[migration_review_mode.md](migration_review_mode.md).
