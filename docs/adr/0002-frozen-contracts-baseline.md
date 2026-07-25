# ADR-0002: Frozen contracts baseline

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00 (`docs/baselines/SCOPE-AS-00/`)
- Git rev: recorded in baseline evidence (must match `git rev-parse HEAD` at baseline capture)
- Related: [scope_2_2_release_invariant.md](../scope_2_2_release_invariant.md), [release_identity/scientific-authorization-contracts-2.2.0.json](../release_identity/scientific-authorization-contracts-2.2.0.json)

## Context

Before SCOPE-AS-01..08 extend schemas (action chain refs, packet freeze, independence blocks, `review_mode`, outcomes, quality aggregates), the public contracts that already ship in SCOPE 2.2.0 must be inventoried and frozen by content hash. Later incompatible changes require new schema files and/or `schema_version` fields; historical fixtures remain valid.

## Decision

### Package pins (authoritative)

| Package | Version | Notes |
|---------|---------|-------|
| `scope-protocol` | `2.2.0` | `pyproject.toml` / `scope._version` |
| `scientific-authorization-contracts` | `2.2.0` | Sole authorization algebra wheel; SCOPE dependency pin |

Contracts wheel release identity (SHA-256):

- Wheel: `517a8a7ec608bfcee29cca7376908395995d8c3a4d2707de253bbafb695a6051`
- Source archive: `220a9c909d2deac5e77434eb04be879deea869f1a0d2f31db0bce068009dd319`
- File: `docs/release_identity/scientific-authorization-contracts-2.2.0.json`
- Wheel filename: `scientific_authorization_contracts-2.2.0-py3-none-any.whl`

Any institutional release must pin the same contracts version **and** wheel hash as SCOPE (see release invariant). Editable path installs are development-only and are not a release pin.

### Enumerated schema freeze (SHA-256 of file bytes)

Hashes below were computed at SCOPE-AS-00 baseline capture. Changing any listed file without a new schema version / superseding ADR is a contract break.

#### SCOPE packet / decision / session / ledger / quality

| Artifact | Path | SHA-256 |
|----------|------|---------|
| Packet | `schemas/scope_packet.schema.json` | `e57e0277e7111aa9dca469002355dcd8831f0b99f80f3e3741cba5a7d7aff87e` |
| Decision | `schemas/scope_decision.schema.json` | `68b88afdbfebcc35683535b5c19ae2063f7d0c23c8c81ff4dbf61f49513d1965` |
| Grant (SCOPE mirror) | `schemas/scope_grant.schema.json` | `cc8d2432b8047609a88e644aedb32d66594eaebfeef960b48da3f89956be1b52` |
| Review session | `schemas/scope_review_session.schema.json` | `12ab0105a297c8e37bca009f9f872c5eac8cb48b178ad6fcf2e574f2703de0b9` |
| Reviewer vote | `schemas/scope_reviewer_vote.schema.json` | `96324771682e90db567aa35584e06d07a3655c62a6ee37cc2539943c1292c734` |
| Review queue | `schemas/scope_review_queue.schema.json` | `8b48219081111d9057957e7c83b114592c53c0d4672ba9189cdf207892e2771b` |
| Quorum policy | `schemas/scope_quorum_policy.schema.json` | `22fc6a19fda73f946009704e337a1a7c80659c277d81d6366d73be847d57dd8f` |
| Ledger event | `schemas/ledger_event.schema.json` | `4accff6988c79c16d3f9b272b3df8b9e6072db4b3d35818f9a4f595dacc2a30e` |
| Quality report | `schemas/quality_report.schema.json` | `f709e03f8d62681a087937d167e738c441f9fbb89b07cd0cb7297c38f4613680` |

#### Contracts wheel (grant / envelope / session / status)

Paths under `scientific-authorization-contracts/src/scientific_authorization_contracts/schemas/`:

| Artifact | Path | SHA-256 |
|----------|------|---------|
| Grant v2 | `scope_grant.v2.schema.json` | `d8552b598672a97eb6929f64b9a27b64cded0304a542d39a8ad4e42a877dd55b` |
| Institutional grant profile | `scope-grant-institutional-v2.schema.json` | `ba8c9b749ba4efe15b3610a85aa2cd6dcc70987ea58bd312ba774c27c99c6dc1` |
| Development grant profile | `scope-grant-development-v2.schema.json` | `e10889ac7c2b029c2291020d56af4f146719fbc889e16a43e61e20f800c069a1` |
| Authorization envelope v2 | `authorization_envelope.v2.schema.json` | `9881294eed119374c328f1d48bd7edb39d32b15450734716959c2a953b1ea918` |
| Authorization manifest v1 | `authorization_manifest.v1.schema.json` | `fa105b839bb74871b06c3be039c41d2b41aace47f1f96c46c07d4e29957cbc24` |
| Session resolution v2 | `session_resolution.v2.schema.json` | `841d45af63415cd9a28b56cecabde6b85acfd9bd42ee10f86210b0b89a8258fd` |
| Grant status v1 | `scope_grant_status.v1.schema.json` | `30530607e71b9e3e3317786dd148d98769c8e95829be4aa45aac448d6c4f04ed` |
| Grant status attestation v1 | `scope_grant_status_attestation.v1.schema.json` | `b971a3449a948621d204ebee25859ca695e17ed759f6f2531c43b19bb150a600` |

### Freeze rules

1. **Extend, version, do not rewrite.** Incompatible changes → new schema file and/or explicit `schema_version` / profile id. Do not silently alter hashed files above.
2. **Historical fixtures stay valid.** Legacy packets/grants without later fields remain readable under legacy profiles.
3. **Unknown schema / profile → fail closed** in production paths (reject or indeterminate), never acceptance.
4. Packet content freeze, `action_chain_id`, and `review_mode` are **not** in this baseline; they are SCOPE-AS-01 / AS-03 work and require new ADRs when landed.

## Consequences

- SCOPE-AS-01+ PRs must cite this inventory when bumping schemas and update hashes in a superseding ADR or an additive appendix ADR.
- Drift detection scripts (`scripts/check_authorization_schema_drift.py`) remain authoritative for algebra duplication; this ADR is the human-readable freeze for institutional review.

## Non-claims

Freezing file hashes does not certify scientific correctness of any reviewed action, does not imply production WORM/IdP readiness, and does not enable pilot mode enforcement by itself. See [ADR-0001](0001-institutional-review-boundaries.md).
