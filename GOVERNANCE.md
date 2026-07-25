# Governance

SCOPE is maintained as an open reference implementation for the Scoped Scientific
Authorization Protocol.

## Current release

- **Latest stable line:** v2.2.x (`scope-protocol` + `scientific-authorization-contracts==2.2.0`)
- **Release profile (in-repo):** institutional pilot AS-08 (`docs/release_manifest.json`)
- **AKTA adapter contract:** `scope-akta-review-v1.0` (consumers branch on `summary.status`)
- **Threat model pin:** `scope-threat-model-v2.2-as08` ([SECURITY.md](SECURITY.md))

See [docs/compatibility_matrix.md](docs/compatibility_matrix.md) for cross-repo
version alignment and [docs/definition_of_done.md](docs/definition_of_done.md) for
what remains external (live IdP, WORM Object Lock, remote ledger).

Architecture decisions are recorded under [docs/adr/](docs/adr/). Accepted ADRs are
immutable except non-semantic typo fixes (ADR-0000).

## Decision making

- Protocol schema and policy changes require review against the design specification,
  threat model, and relevant ADRs.
- Breaking changes require a **major semver bump**.
- Additive CLI flags and optional REST fields may ship in minor releases when schemas
  remain backward compatible.
- New authorization semantics require a new ADR before merge.

## Roles

- **Maintainers** — merge contributions, cut releases, triage security advisories
- **Contributors** — propose changes via pull request
- **Integrators** — AKTA, PF-Core, PCS, VSA adapter authors

## Release policy

Semantic versioning from v0.1 onward.

| Milestone | Theme |
| --------- | ----- |
| v0.8.x | Session workflow, split AKTA summary contracts |
| v0.9.x | AKTA session-complete orchestration, ecosystem demo |
| v0.10.x | Production trust adapters (IdP, KMS, RBAC sync, WORM sink) |
| v0.11.x | Workflow product (webhooks, tickets, tenant isolation) |
| v1.0.x | Schema freeze, compatibility matrix, governance alignment |
| v2.0.x | AuthorizationEnvelope redesign; VerifiedDecision grants |
| v2.2.x | Closed-loop grants + institutional pilot AS hardening |

### Institutional pilot freeze criteria (AS-08)

- Offline gates green: `python scripts/run_institutional_offline_gates.py`
- ADR tree through ADR-0010; DoD non-claims explicit
- Full-stack fixture reconstructable: `examples/institutional_pilot_as/`
- Live IdP / WORM / remote ledger **not** claimed without operator infra

## Breaking-change policy (AKTA contract)

- Summary schema field removals or type changes → major bump + migration guide
- New optional summary fields → minor bump
- CLI-only additive flags under existing contract → patch or minor with docs update

Migration guides: [docs/akta_review_contract.md](docs/akta_review_contract.md),
[docs/migration_2.2.md](docs/migration_2.2.md), and AS migration docs under `docs/migration_*.md`.

## Security advisories

Security fixes may be backported to supported minor lines per the
[SECURITY.md](SECURITY.md) supported-versions table.
