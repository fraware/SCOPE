# Migration: action_chain_id and packet freeze (SCOPE-AS-01)

## Summary

SCOPE-AS-01 introduces freeze-profile packets and a shared `action_chain_id` (UUID4) across the review chain. Writers always finalize; legacy packets remain readable.

## Profiles

| Profile | Recognition | Writers | Grant issuance |
|---------|-------------|---------|----------------|
| Legacy | Missing `packet_freeze_profile` | Historical fixtures only | Rejected (non-frozen) |
| Freeze v1 | `packet_freeze_profile == "scope-packet-freeze-v1"` | `create_packet` / `revise_packet` | Allowed when hash + digests verify |

## Field split (ADR-0003)

| Field | Meaning |
|-------|---------|
| `packet_version` | SCOPE package version |
| `content_revision` | Monotonic content revision (starts at 1) |
| `packet_id` | Stable across revisions |
| `supersedes_packet_hash` | Prior revision hash (optional) |
| `action_chain_id` | UUID4 lifecycle id |
| `artifact_digests` | Digests of reviewer-visible artifacts |

## Compatibility

- **Read-only legacy:** `validate_packet` accepts packets that lack freeze fields (schema `additionalProperties` / optional new fields).
- **New writers:** `ScopeEngine.create_packet` returns a deep-frozen `FinalizedPacket` with `content_revision=1` and a new `action_chain_id` unless supplied.
- **Revision:** `ScopeEngine.revise_packet(prior, ...)` keeps `packet_id` / `action_chain_id`, increments `content_revision`, sets `supersedes_packet_hash`. Never mutates `prior`.
- **Grants:** `source.action_chain_id` is optional for legacy grant fixtures; production finalization requires it. VSA on the packet requires `vsa_evidence_bundle_id` + `vsa_evidence_bundle_hash` on grant `source`.
- **Ledger:** Events that reference the chain may include top-level `action_chain_id` (optional for historical rows).

## Rollback

Do not rewrite historical ledger rows. Feature acceptance is profile-based: legacy packets stay read-only; disable freeze writers only by reverting this change set. Contracts wheel remains pin-compatible at 2.2.0 with additive source validators.

## Explicit non-claims

Freeze and chain ids record review custody bindings. They do not certify scientific truth, replace AKTA, or provide WORM guarantees by themselves.
