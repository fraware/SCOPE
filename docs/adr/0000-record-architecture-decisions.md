# ADR-0000: Record architecture decisions

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00 (`docs/baselines/SCOPE-AS-00/`)

## Context

SCOPE 2.2.0 already ships institutional grant, ledger, and adapter machinery, but architectural intent lived only in narrative docs. Institutional hardening (SCOPE-AS-00..08) changes public contracts and claim boundaries. Those decisions must be discoverable, immutable once accepted, and fail-closed in documentation: readers must know what SCOPE claims and what it explicitly does not claim.

## Decision

1. Architecture Decision Records (ADRs) live under `docs/adr/` with zero-padded numeric IDs and kebab-case titles (`NNNN-short-title.md`).
2. Every ADR states **Status**, **Date**, **Context**, **Decision**, **Consequences**, and **Non-claims** (or an explicit pointer to ADR-0001 for shared non-claims).
3. Accepted ADRs are immutable historical records. Corrections that change semantics require a new ADR that supersedes the prior one; editorial typo fixes that do not change meaning are allowed in place with a dated note.
4. Schema or enforcement semantics that change production behavior require an ADR in the same PR as the code change (see institutional hardening plan SCOPE-AS-01..08).
5. README and `docs/definition_of_done.md` must reference the active institutional ADR IDs so the tree is reachable from the project entry points.

## Consequences

- Reviewers and operators have a single freeze point for mission, non-claims, and contract inventory before schema growth.
- Later PRs cite ADR IDs instead of re-arguing baseline reality.
- Doc-only rollback of SCOPE-AS-00 reverts this tree and baseline evidence; no schema migration is implied.

## Non-claims

This process ADR does not itself freeze schemas, pilot modes, or runtime behavior. Those are ADR-0001 and ADR-0002.
