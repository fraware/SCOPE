# Definition of Done — Institutional Readiness

SCOPE is institution-ready only when all items below pass acceptance tests.
Until then, treat production marketing claims as blocked.

```text
[x] Scopes use a capability partial order.
[x] Every grant is based on cryptographically verified decisions (production path).
[ ] Production requires institutional identity and RBAC (pilot incomplete — live IdP still external).
[x] Minimum IAL and SAL are policy-enforced.
[x] Tenant identity is bound to authenticated principal (REST); Postgres RLS policies present.
[x] Public APIs accept no arbitrary filesystem paths (REST).
[x] Ledger appends are transactional and concurrency-safe (SQLite/Postgres).
[ ] WORM and remote verification claims are production-certified on live infra.
[x] Session grants preserve reviewer artifacts (export pack + provenance).
[x] Effective authorization policy is schema/semantic validated and hash-bound.
[x] Artifact identifiers are collision-resistant (UUID4).
[ ] AKTA, PF, and PCS live contract tests are mandatory when SCOPE_REQUIRE_LIVE_CONTRACTS is set.
[x] Institutional CI profile exists (Postgres service + optional live contracts).
[x] Pilot chain can be reconstructed from fixture artifacts (offline script).
```

## Acceptance status (SCOPE 2.1)

| Item | In-repo acceptance | Live infra still required |
| --- | --- | --- |
| Capability partial order | Yes (`AuthorizationEnvelope` tests) | No |
| VerifiedDecision grants | Yes (production path tests) | Institutional IdP pilot |
| Identity + RBAC | Policy + fail-closed mapping + production REST IdP gate | Live IdP/SAML directory |
| Min IAL/SAL | Policy + enforcement tests | Raise IAL/SAL for site policy |
| Tenant binding | REST auth + SQLite hard partition + Postgres RLS SQL | Live Postgres RLS certification |
| No FS paths in public API | REST models | CLI path ops remain operator-local |
| Transactional ledger | SQLite + Postgres adapters; institutional CI runs live Postgres | Live Postgres HA |
| WORM | `S3ObjectLockWormSink` mocked lock/confirm/legal-hold tests | Live AWS Object Lock bucket |
| Verified remote | Signed ack + Merkle + replay/forgery tests | Live remote ledger service |
| Session artifacts | Export pack + credential fields | Institutional export custody |
| Policy signed/hash-bound | Manifest digest + schema gate; production refuses unsigned | Institutional manifest signing keys |
| Collision-resistant IDs | UUID4 | No |
| Live contracts | Env-gated; mandatory when `SCOPE_REQUIRE_LIVE_CONTRACTS` | Sibling PF/PCS/AKTA repos |
| Pilot reconstruction | `scripts/reconstruct_pilot_chain.py` + tests | Independent third-party audit |
| Institutional CI | Job `institutional` + `scripts/ci.sh --institutional` + env template / clone helpers | Org clone URL vars + live IdP/JWKS + production keys |

## What must NOT be marketed as done

- Production-certified WORM retention (needs live Object Lock bucket verification)
- Production-certified verified remote ledger (needs live signer/service)
- Multi-tenant isolation certified across all stores under load (needs live Postgres RLS audit)
- KMS/HSM SAL4 on a vendor-certified HSM (in-repo attestation registry + local verify are reference-grade)
- Green institutional CI against pinned live AKTA/PF/PCS revisions without org-configured sibling checkouts
