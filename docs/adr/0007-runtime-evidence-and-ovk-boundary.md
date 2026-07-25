# ADR-0007: Runtime evidence export and OVK boundary

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00..04
- Related: [ADR-0001](0001-institutional-review-boundaries.md), [ADR-0006](0006-institutional-grant-hardening.md), [migration_runtime_evidence.md](../migration_runtime_evidence.md)

## Context

Institutional pilots must reconstruct runtime use of grants: preflight evaluation, atomic consume, blocks, and revocation/expiration observations, including PF-Core and PCS export references when those exports exist. A separate obligation-verification kernel (OVK) exists in the broader ecosystem, but SCOPE must not take a live OVK dependency in CI for this release.

## Decision

1. **Stable ledger subtypes** (metadata payloads under `schemas/runtime_evidence_event.schema.json`):
   - `runtime_preflight` — non-consuming evaluation evidence
   - `runtime_consume` — atomic use row (legacy alias `grant_used` still counted); payload includes idempotency key, remaining authority, allow/block
   - `runtime_blocked` — canonical violation/block (legacy aliases normalized for metrics)
   - `revocation_status_observed` — revoke/supersede/expire observation at check time (includes absolute expiration when present)
2. **Chain identity on every runtime evidence payload:** `action_chain_id`, `grant_id` / `grant_hash`, and `pf_trace_ref` / `pcs_release_ref` (null until exports exist). Claiming an export without refs fails closed.
3. **PF/PCS adapters** round-trip `action_chain_id` and trace/release refs; reconstruction rebuilds preflight → consume → export from fixtures.
4. **OVK boundary (this release):**
   - **PF-Core** is the in-repo machine-checked obligation / predicate layer (`adapters/pf_core/`).
   - **OVK** remains out-of-repo. `adapters/ovk/` exposes conformance hooks and a local fake checker only. No live OVK client and no OVK dependency in CI.
5. **Optional policy** `runtime_evidence_policy.yaml`: when `require_preflight_before_consume` is true, `authorize_and_consume` fails closed without a prior allowed `runtime_preflight` for the same grant + `action_hash`.

## Consequences

- Quality metrics and ledger use counters treat `runtime_consume` and legacy `grant_used` as use events; `runtime_blocked` and legacy violation types as blocked events.
- Pilots that enable the preflight gate must call `preflight_authorize` before consume.
- AS-06 outcome links can assume reconstructable runtime evidence rows exist for institutional consume paths.

## Non-claims

Runtime evidence records custody of authorization checks and exports. It does not certify scientific correctness, replace AKTA admissibility, prove WORM retention, or assert that a live OVK deployment verified any obligation. See ADR-0001.
