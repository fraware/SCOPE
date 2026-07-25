# Scoped Scientific Authorization

SCOPE **2.2.0** turns AKTA `review_required` and `authorization_required` outputs into
structured scientific review packets, typed reviewer assignments, scoped decisions,
expiring grants, runtime obligations, and audit-ready records. Institutional pilot
hardening (AS-01..AS-08) adds freeze, independence evidence, review modes, grant
bindings, runtime evidence, append-only outcomes, and privacy-safe quality metrics.

SCOPE records human review authority and bounded grant use. It does **not** certify
scientific correctness, replace AKTA admissibility, or prove live IdP/WORM/remote
ledger custody. See [ADR-0001](adr/0001-institutional-review-boundaries.md).

## Core doctrine

Review is a role, artifact, scope, expiration, and accountability trail.

See [review_doctrine.md](review_doctrine.md) and [field_thesis.md](field_thesis.md).

## Artifacts

1. **SCOPE Packet** — frozen reviewer-visible artifacts (`action_chain_id`, digests)
2. **SCOPE Decision** — structured response with identity, independence, and authority provenance
3. **SCOPE Grant** — machine-readable authorization with institutional bindings and expiration
4. **SCOPE Ledger** — hash-chained audit trail (runtime evidence, outcomes, revocations)
5. **SCOPE Quality Report** — process/calibration metrics with denominators (not scientific truth)

## Assurance models

| Model | Levels | Purpose |
|-------|--------|---------|
| Identity assurance (IAL) | IAL0–IAL4 | How reviewer identity was established |
| Signing assurance (SAL) | SAL0–SAL4 | How decisions and grants were signed |
| Authority checks | Two-stage | Org RBAC then SCOPE scope policy separation |
| Pilot review mode | 1–5 | Shadow / read-only / execution-adjacent / bounded grant |

Details: [identity_assurance.md](identity_assurance.md), [signing_assurance.md](signing_assurance.md),
[rbac_scope_authority.md](rbac_scope_authority.md), [pilot_sequence.md](pilot_sequence.md).

## Ecosystem role

- **AKTA** classifies scientific action admissibility
- **SCOPE** reviews and authorizes within scope
- **PF-Core** verifies runtime compliance (`pf-core-v0.5` obligations)
- **PCS** packages release artifacts (`pcs-v0.5` manifests)
- **OVK** remains out-of-repo; in-repo hooks are local fake conformance only (ADR-0007)

Primary AKTA path: `scope akta review` — see [akta_review_contract.md](akta_review_contract.md).

## Reconstruction and gates

```bash
python scripts/run_institutional_offline_gates.py
python scripts/reconstruct_pilot_chain.py --pilot-dir examples/institutional_pilot_as --institutional-stack
```

## Documentation index

| Topic | Document |
|-------|----------|
| ADR tree | [adr/](adr/) |
| Institutional boundaries / non-claims | [adr/0001-institutional-review-boundaries.md](adr/0001-institutional-review-boundaries.md) |
| Pilot release boundaries | [adr/0010-institutional-pilot-release-boundaries.md](adr/0010-institutional-pilot-release-boundaries.md) |
| Definition of done | [definition_of_done.md](definition_of_done.md) |
| Limitations | [limitations.md](limitations.md) |
| Threat model | [threat_model.md](threat_model.md) |
| Runbooks | [runbooks/](runbooks/) |
| Pilot sequence | [pilot_sequence.md](pilot_sequence.md) |
| Pilot onboarding | [institutional_pilot_guide.md](institutional_pilot_guide.md) |
| Trust assumptions | [trusted_boundary.md](trusted_boundary.md) |
| Quality metrics | [quality_metrics.md](quality_metrics.md) |
| AS migrations | [migration_action_chain.md](migration_action_chain.md), [migration_reviewer_independence.md](migration_reviewer_independence.md), [migration_review_mode.md](migration_review_mode.md), [migration_grant_hardening.md](migration_grant_hardening.md), [migration_runtime_evidence.md](migration_runtime_evidence.md), [migration_outcome_feedback.md](migration_outcome_feedback.md), [migration_quality_metrics.md](migration_quality_metrics.md) |
| 2.2 upgrade | [migration_2.2.md](migration_2.2.md) |
| Integration contracts | [external_integration_contracts.md](external_integration_contracts.md) |
| Reviewer guidance | [reviewer_guide.md](reviewer_guide.md) |
| Baselines | [baselines/](baselines/) |
