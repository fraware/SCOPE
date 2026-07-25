# ADR-0005: Pilot review_mode enforcement

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00..02
- Related: [ADR-0001](0001-institutional-review-boundaries.md), [pilot_sequence.md](../pilot_sequence.md), [migration_review_mode.md](../migration_review_mode.md)

## Context

ADR-0001 defined five institutional pilot modes as normative vocabulary, but runtime grant issuance did not enforce them. Docs stages (shadow / draft-only / bounded validation) described deployment guidance only. Without a first-class `review_mode`, shadow reviews could be mistaken for authorizing paths, and unset production packets risked silent grant enablement.

## Decision

1. **Enum (stable names):** `retrospective_simulated`, `prospective_blinded_shadow`, `read_only_operational`, `execution_adjacent_approval`, `bounded_execution_grant`.
2. **First-class field** on freeze-profile packet, review session artifact, queue entry, and decision (copied from packet at submit).
3. **Grant enforcement (fail closed)** in `GrantEngine.issue`, `ScopeEngine.issue_grant`, and `issue_grant_from_session` (before session resolution can invent authority). CLI and REST use the engine — no bypass.
4. **Modes 1–3:** grant issuance raises; decisions are labeled `authorization_status=non_authorizing`.
5. **Mode 2:** decisions require `reviewer.independence.blinding_condition=blinded`.
6. **Mode 4:** grants only for non-execution families under `policy/review_mode_grant_policy.yaml` responsibility ceiling (default max `R4_methodological_modification`). YAML may tighten, not expand to `execution`.
7. **Mode 5:** full institutional grant path.
8. **Production default:** unset `review_mode` under `SCOPE_PRODUCTION_MODE` resolves to `read_only_operational` (never silent grant enablement). New production packets stamp that default at create.
9. **Mode isolation:** decision/session/queue `review_mode` must match the packet; non-authorizing artifacts cannot authorize a mode-5 packet. Escalation requires `revise_packet(..., review_mode=...)` (new `content_revision`) and re-review bound to the new `packet_hash`.
10. **Unknown mode:** reject (fail closed).

## Consequences

- Production grant tests and pilots must set `bounded_execution_grant` (or mode 4 with allowed envelopes) explicitly.
- AS-04 grant hardening can assume mode gates already refuse shadow authorization.
- Stage narrative in `docs/pilot_sequence.md` remains deployment guidance mapped onto these modes.

## Non-claims

`review_mode` does not certify scientific correctness, replace AKTA admissibility, or prove reviewer honesty. See ADR-0001.
