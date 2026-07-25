# SCOPE 2.2 Release Invariants

**Current pin:** `scope-protocol==2.2.0` and `scientific-authorization-contracts==2.2.0`
(see `pyproject.toml` and `docs/release_manifest.json`).

Historical branch-cut baseline for the `release/2.2` line was **2.1.0**. The table
below records that freeze → target transition; integrators must consume **2.2.0**.

## Six release invariants

1. **One shared contracts wheel.** SCOPE and AKTA consume the same `scientific-authorization-contracts==2.2.0` artifact, pinned by SHA-256 wheel hash. Algebra, schemas, vocabularies, and hash canonicalization live only in that package.

2. **Covers-based operation algebra.** Privilege is defined only by explicit per-family `covers` DAGs (reachability), never by array index / total rank. Incomparable siblings (for example queue `set_priority` vs `robot_submit`) must remain incomparable.

3. **Fully immutable signed grants.** Nested structures are deep-frozen (lists as tuples). Persistence and transport use `CanonicalGrantBytes`. Any parse-to-dict path is untrusted until the signature over those bytes is re-verified.

4. **Complete source-chain hash bindings.** Issued grants bind AKTA record, review trigger, packet, and decision IDs **and** hashes (plus session fields when applicable). Upstream hashes are copied, never re-canonicalized under SCOPE hashing. Institutional / AS-04 writers also bind `action_chain_id` and the frozen packet `artifact_digests` map into grant `source`, plus environment / absolute expiration / revocation provenance (see [migration_grant_hardening.md](migration_grant_hardening.md)).

5. **Fail-closed controls and context.** Mandatory controls require bound `control_evidence` (no `satisfied` default). Issuance does not fabricate `tenant_id` / `project_id` / `protocol_version`. Missing required context yields `insufficient_review_context`.

6. **Mandatory SCOPE↔AKTA wheel interoperability.** Release tags run a fail-closed 14-step wheel conformance runner. Presence of an AKTA checkout without strict verify APIs is not a pass. Cut `2.2.0` only when the runner is green under the same contracts wheel hash.

## Branch policy

- Branch: `release/2.2`
- Allowed: P0/P1 items from the SCOPE 2.2 Closed-Loop Authorization plan
- Blocked: new feature PRs unrelated to those items

## Version targets

| Package | Branch-cut freeze | Released pin |
|---------|-------------------|--------------|
| `scope-protocol` | 2.1.0 | **2.2.0** |
| `scientific-authorization-contracts` | 2.1.0 | **2.2.0** |

Institutional pilot AS hardening (AS-01..AS-08) is additive on this pin. See
[scope_2_2_release_notes.md](scope_2_2_release_notes.md) and
[adr/0010-institutional-pilot-release-boundaries.md](adr/0010-institutional-pilot-release-boundaries.md).
