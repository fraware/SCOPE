# ADR-0003: Packet content revision and freeze

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00 (`docs/baselines/SCOPE-AS-00/`)
- Related: [ADR-0002](0002-frozen-contracts-baseline.md), [migration_action_chain.md](../migration_action_chain.md)

## Context

Before SCOPE-AS-01, packets were hashed via `attach_hash` but were mutable dicts. `packet_version` was set to the SCOPE package `__version__`, which conflated software identity with content revision. Grants already used assemble → hash → sign → deep-freeze. Institutional review requires the same immutability for packets: evidence available to the reviewer must be digest-bound, and new evidence must create a new revision rather than mutate frozen bytes.

## Decision

1. **`packet_version` remains the SCOPE package version** that produced the artifact (software identity).
2. **`content_revision` is a monotonic integer starting at 1** for freeze-profile packets. It increments on `revise_packet` when evidence changes.
3. **`packet_id` stays stable across revisions.** Optional `supersedes_packet_hash` points at the prior revision's `packet_hash`.
4. **`action_chain_id` (UUID4)** is required on freeze-profile writers and binds packet → decision → session → grant source → relevant ledger events for one proposed-action lifecycle.
5. **Freeze profile** `scope-packet-freeze-v1`: canonicalize → `artifact_digests` map → `packet_hash` → deep-freeze `FinalizedPacket`. Mutation after finalize raises.
6. **Legacy packets** without freeze-profile fields remain valid for read-only validation. New writers always finalize. Grant issuance rejects non-frozen or hash-mismatched packets. Production paths reject missing/invalid `action_chain_id`.
7. When `review_artifacts.vsa_report` is present, packet `source` and grant `source` must carry `vsa_evidence_bundle_id` + `vsa_evidence_bundle_hash`.

## Consequences

- AS-02+ can assume frozen packets and chain ids when issuing grants and recording independence/outcomes.
- Schema changes are additive (`additionalProperties` / optional fields); historical fixtures stay readable.
- Contracts `validate_source_block` accepts optional `action_chain_id` / VSA binding and requires them when callers set `require_action_chain_id` / `require_vsa_binding` (production / VSA paths).

## Non-claims

Packet freeze does not certify scientific correctness of evidence, does not replace AKTA admissibility, and does not imply WORM ledger custody. See [ADR-0001](0001-institutional-review-boundaries.md).
