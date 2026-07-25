# Compatibility Matrix (v2.2)

Published version alignment for SCOPE and partner integrations at **2.2.0**.

## Core versions

| Component | Version constant | Notes |
|-----------|------------------|-------|
| SCOPE package | `2.2.0` | Semver from `scope/_version.py` / `pyproject.toml` |
| Contracts wheel | `scientific-authorization-contracts==2.2.0` | Sole authorization algebra; SHA-256 pin in release identity |
| Policy bundle | `scope-core-v1.0` / `scope-core-v2.0` (IAL) | See `docs/release_manifest.json` |
| AKTA review contract | `scope-akta-review-v1.0` | Branch on `summary.status` |
| PF obligation | `pf-core-v0.5` | `obligation_version` |
| PCS manifest | `pcs-v0.5` | `manifest_version` |
| Threat model | `scope-threat-model-v2.2-as08` | [threat_model.md](threat_model.md) |
| VSA report import | adapter-local | No semver field; schema-stable fields documented |
| Institutional pilot profile | `institutional_pilot_as08` | Offline gates + `examples/institutional_pilot_as/` |

## Cross-repo compatibility

| SCOPE | Contracts | AKTA | PF-Core | PCS | VSA |
|-------|-----------|------|---------|-----|-----|
| 2.2.x | 2.2.0 (same wheel hash) | scope-akta-review-v1.0 + shared wheel | pf-core-v0.5 | pcs-v0.5 | ScientificReport v1 |
| 2.0.x / 2.1.x | matching pin | envelope-first paths | pf-core-v0.5 | pcs-v0.5 | ScientificReport v1 |
| 1.0.x | n/a (pre-wheel split) | ≥ 0.4 trigger aliases | pf-core-v0.5 | pcs-v0.5 | ScientificReport v1 |
| 0.11.x | — | scope-akta-review-v0.9+ | pf-core-v0.5 | pcs-v0.5 | ScientificReport v1 |
| 0.8.x | — | scope-akta-review-v0.8.1 | pf-core-v0.5 | pcs-v0.5 | ScientificReport v1 |

SCOPE and AKTA **must** consume the same contracts wheel version and hash for AS-04+
validators. Mismatched pins fail closed at interop.

## Schema stability (2.2)

Additive AS fields (freeze, independence, review_mode, grant bindings, runtime
evidence, outcomes, quality v3) are documented in `docs/migration_*.md`. Removals
or type changes of frozen fields require a major SCOPE bump and a new ADR.

| Schema / contract | Stable since |
|-------------------|--------------|
| `scope_akta_review_summary.schema.json` | v1.0.0 |
| `scope_akta_review_session_summary.schema.json` | v1.0.0 |
| Institutional grant / envelope (contracts 2.2) | v2.2.0 |
| `pf_scope_obligation.schema.json` | v0.7.0 |
| `pcs_scope_artifact.schema.json` | v0.7.0 |
| `scope_review_queue.schema.json` | v0.7.0 |
| `runtime_evidence_event.schema.json` | AS-05 |
| `scope_outcome_link.schema.json` | AS-06 |
| Quality report `report_version` 3.0 | AS-07 |

## Migration guides

- **2.1 → 2.2:** [migration_2.2.md](migration_2.2.md), [scope_2_2_release_invariant.md](scope_2_2_release_invariant.md)
- **AS-01..AS-07:** `migration_action_chain.md`, `migration_reviewer_independence.md`, `migration_review_mode.md`, `migration_grant_hardening.md`, `migration_runtime_evidence.md`, `migration_outcome_feedback.md`, `migration_quality_metrics.md`
- **AS-08 release:** [adr/0010-institutional-pilot-release-boundaries.md](adr/0010-institutional-pilot-release-boundaries.md), [runbooks/](runbooks/)
- Historical: [migration_2.0.md](migration_2.0.md), [akta_review_contract.md](akta_review_contract.md)

See also [external_integration_contracts.md](external_integration_contracts.md).
