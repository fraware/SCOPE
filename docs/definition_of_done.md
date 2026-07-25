# Definition of Done — Institutional Readiness

SCOPE is institution-ready only when all items below pass acceptance tests.
Until then, treat production marketing claims as blocked.

Architecture boundaries and frozen contracts: [ADR-0000](adr/0000-record-architecture-decisions.md), [ADR-0001](adr/0001-institutional-review-boundaries.md) (non-claims + five pilot modes), [ADR-0002](adr/0002-frozen-contracts-baseline.md), [ADR-0003](adr/0003-packet-content-revision-and-freeze.md) (packet freeze + content_revision), [ADR-0004](adr/0004-reviewer-independence-evidence.md) (independence evidence ≠ honesty/competence), [ADR-0005](adr/0005-pilot-review-mode-enforcement.md) (review_mode), [ADR-0006](adr/0006-institutional-grant-hardening.md) (grant bindings), [ADR-0007](adr/0007-runtime-evidence-and-ovk-boundary.md) (runtime evidence), [ADR-0008](adr/0008-outcome-feedback-append-only.md) (append-only outcomes/reflections), [ADR-0009](adr/0009-quality-metrics-privacy-and-calibration.md) (quality aggregates + calibration proxies), [ADR-0010](adr/0010-institutional-pilot-release-boundaries.md) (pilot release boundaries). Baseline evidence: [baselines/SCOPE-AS-00](baselines/SCOPE-AS-00/) … [baselines/SCOPE-AS-08](baselines/SCOPE-AS-08/). Migration: [migration_action_chain.md](migration_action_chain.md), [migration_reviewer_independence.md](migration_reviewer_independence.md), [migration_grant_hardening.md](migration_grant_hardening.md), [migration_runtime_evidence.md](migration_runtime_evidence.md), [migration_outcome_feedback.md](migration_outcome_feedback.md), [migration_quality_metrics.md](migration_quality_metrics.md). Runbooks: [runbooks/](runbooks/). Full-stack fixture: [examples/institutional_pilot_as/](../examples/institutional_pilot_as/).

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
[x] Immutable packet per review (SCOPE-AS-01; freeze + content_revision).
[x] Reviewer independence evidence required on production / execution-adjacent paths (SCOPE-AS-02; evidence ≠ honesty/competence).
[x] Shadow / non-authorizing modes cannot issue grants (SCOPE-AS-03).
[x] Institutional grants bind action chain, digests, environment, validity, revocation (SCOPE-AS-04).
[x] Runtime preflight/consume + PF/PCS refs reconstructable offline (SCOPE-AS-05).
[x] Outcomes and reflections are append-only; decisions immutable (SCOPE-AS-06).
[x] Quality metrics report denominators/missingness without scientific truth claims (SCOPE-AS-07).
[x] Institutional pilot release: runbooks + full-stack fixture + offline gates (SCOPE-AS-08).
```

## Acceptance status (SCOPE 2.2 + AS-08)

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
| Pilot reconstruction | `examples/institutional_pilot_as/` + `reconstruct_pilot_chain.py --institutional-stack` | Independent third-party audit |
| Institutional offline gates | `scripts/run_institutional_offline_gates.py` (AS-01..AS-08) | No (Postgres optional via `--institutional`) |
| Institutional CI | Job `institutional` + `scripts/ci.sh --institutional` + env template / clone helpers | Org clone URL vars + live IdP/JWKS + production keys |
| AS work-order acceptance | Mapped in fixture `acceptance_mapping.json` + ADR-0010 (includes AS-02 independence) | Live IdP/WORM/remote ledger |

## What must NOT be marketed as done

- Production-certified WORM retention (needs live Object Lock bucket verification)
- Production-certified verified remote ledger (needs live signer/service)
- Multi-tenant isolation certified across all stores under load (needs live Postgres RLS audit)
- KMS/HSM SAL4 on a vendor-certified HSM (in-repo attestation registry + local verify are reference-grade)
- Green institutional CI against pinned live AKTA/PF/PCS revisions without org-configured sibling checkouts
- Live institutional IdP / directory certification (in-repo OIDC/SAML adapters are reference-grade)
