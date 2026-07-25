# ADR-0010: Institutional pilot release boundaries

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00..07 complete; SCOPE-AS-08 release packaging
- Related: [ADR-0001](0001-institutional-review-boundaries.md), [definition_of_done.md](../definition_of_done.md), [runbooks/](../runbooks/), [examples/institutional_pilot_as/](../../examples/institutional_pilot_as/)

## Context

AS-01..AS-07 delivered frozen packets, independence evidence, review_mode
enforcement, grant hardening, runtime evidence, append-only outcomes, and
privacy-safe quality aggregates. Operators and auditors need a single release
boundary that states what an offline reconstruction proves and what remains
external infrastructure.

## Decision

1. **Pilot release artifact set (in-repo):**
   - Runbooks under `docs/runbooks/` (deployment, identity, key management,
     review operations, incident/revoke)
   - Full-stack fixture `examples/institutional_pilot_as/` covering packet freeze
     → independence → mode 5 grant → consume → PF/PCS → outcome link
   - Offline gates via `scripts/run_institutional_offline_gates.py` (AS-01..AS-08
     tests + reconstruction; no live Postgres required)
   - ADR tree through this ADR; DoD and SECURITY updated for claim boundaries
2. **Acceptance mapping** for the pilot release is recorded in the fixture
   (`acceptance_mapping.json`) and reconstructed by
   `scripts/reconstruct_pilot_chain.py --institutional-stack`.
3. **External (explicitly not claimed by AS-08):** live institutional IdP,
   live WORM Object Lock certification, live remote ledger authority, and
   live sibling AKTA/PF/PCS contract checkouts unless
   `SCOPE_REQUIRE_LIVE_CONTRACTS` is set with paths present.
4. **Historical immutability:** pilot release packaging must not mutate signed
   historical decisions, frozen packets, or reopen shadow authorization paths.

## Consequences

- Reviewers can reconstruct the institutional chain offline and map each work-
  order acceptance criterion to AS-01..AS-08.
- Institutional CI with Postgres remains optional documentation in runbooks;
  offline gates are the default PR/laptop path.
- Marketing and DoD continue to block production claims that require live infra.

## Non-claims

AS-08 does **not** certify scientific correctness, replace AKTA admissibility,
prove reviewer honesty/competence, certify live IdP/WORM/remote ledger, or
assert that quality metrics are scientific ground truth. See ADR-0001 and
ADR-0009.
