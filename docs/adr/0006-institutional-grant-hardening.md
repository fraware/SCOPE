# ADR-0006: Institutional grant hardening

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00..03
- Related: [ADR-0001](0001-institutional-review-boundaries.md), [ADR-0003](0003-packet-content-revision-and-freeze.md), [ADR-0005](0005-pilot-review-mode-enforcement.md), [migration_grant_hardening.md](../migration_grant_hardening.md)

## Context

AS-01 froze packets with `action_chain_id` and `artifact_digests`. AS-03 blocked shadow modes from issuing grants. Production grants still allowed null `absolute_expiration`, empty environment bindings, and omitted revocation provenance. Approved envelopes could theoretically widen at finalize relative to the reviewer-approved envelope. Atomic consume existed but lacked a focused adversarial suite for scope expansion, tenant mismatch, digest mismatch, and action mismatch.

## Decision

1. **Source bindings (all freeze-profile issuances):** grant `source` must carry UUID4 `action_chain_id` and the full frozen-packet `artifact_digests` map (verified against packet bytes at issue).
2. **Institutional / production environment:** `authorization_envelope.environment` requires non-empty `tenant_id`, `project_id`, and `institution_id`. Missing values fail closed (`insufficient_review_context` / institutional binding errors). Values are never fabricated.
3. **Cardinality / usage budget:** keep envelope `cardinality.maximum_uses` and grant `constraints.single_use`. Optional `constraints.usage_budget` object: `max_uses` required when present (alias of maximum uses), optional `max_effects`. Monetary budget fields are rejected.
4. **Validity:** institutional profile requires parseable `expiration.absolute_expiration`. `expires_after` event triggers remain supported and are documented; they do not substitute for absolute expiration on institutional grants.
5. **No scope expansion at finalize:** issued envelope and flattened `allowed_tools` must be equal or narrower than the decision's `approved_authorization_envelope`.
6. **Revocation provenance:** every issued grant embeds `provenance.revocation_policy_id` and `provenance.ledger_revoke_path` from `policy/revocation_policy.yaml` (defaults: `scope-ledger-revoke-v1` / `grant_revoked`).
7. **Atomic consume preserved:** preflight vs authorize-and-consume + ledger idempotency unchanged; AS-04 adds negative tests only.

## Consequences

- Signed / institutional grant tests and pilots must supply absolute expiration and institution binding on the approved envelope.
- Contracts wheel schemas gain additive fields (`artifact_digests`, `institution_id`, institutional required provenance/expiration). SCOPE and AKTA must share the same wheel (see release notes / migration).
- AS-05 runtime audit events can assume grants already bind chain digests, environment, absolute expiration, and revoke path ids.

## Non-claims

Grant hardening does not certify scientific correctness, replace AKTA admissibility, prove WORM retention, or guarantee live IdP identity. See ADR-0001.
