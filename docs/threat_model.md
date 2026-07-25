# Threat Model

| Field | Value |
|-------|-------|
| `threat_model_version` | `scope-threat-model-v2.2-as08` |
| Pin referenced from | [SECURITY.md](../SECURITY.md) |
| Non-claims | [ADR-0001](adr/0001-institutional-review-boundaries.md), [ADR-0010](adr/0010-institutional-pilot-release-boundaries.md) |

## Threats addressed (v0.7 / 2.2 / AS carried forward)

- Schema validation failures on AKTA imports, packets, decisions, grants, and session artifacts
- Decision tampering (canonical hashes; optional Ed25519 signatures in production mode)
- Grant broadening (envelope covers algebra; overbroad approval rejection; AS-04 finalize expansion check)
- Stale approval reuse (expiration checks on protocol version, evidence state, domain overlay, and more)
- Unknown scope / invalid role (fail closed)
- Ledger deletion or tampering (local hash chain verification)
- Fake reviewer identity (partial mitigation via IAL/OIDC/RBAC at IAL3–IAL4; registry key binding at SAL3)
- Unsigned production grants (production mode requires signed decisions; minimum SAL enforced)
- Remote ledger loss (delivery modes: best_effort, at_least_once spool, fail_closed for high-risk grants)
- Queue workflow bypass (explicit 10-state transitions; forbidden direct grant paths)
- Mutable review packets after freeze (AS-01 deep-freeze + content_revision)
- Missing independence evidence on production / execution-adjacent paths (AS-02 fail closed)
- Shadow / read-only modes issuing grants (AS-03 `review_mode` gate)
- Runtime checks without reconstructable evidence (AS-05 ledger subtypes + PF/PCS refs)
- Outcome rewrite of historical decisions (AS-06 append-only links/reflections)

## Threats partially addressed

- Collusion and institutional pressure (quality metrics detect rubber-stamping; not prevented)
- Artifact substitution without hash verification (packets use digest maps; operator custody remains)
- HSM/KMS key exfiltration (SAL4 interface documented; operator-managed external integration)

## Threats not fully addressed

- Reviewer competence, honesty, or scientific judgment (independence attestations are recorded evidence only — not proof; see [ADR-0004](adr/0004-reviewer-independence-evidence.md))
- Domain safety, legal compliance, or physical lab safety
- Live directory sync for enterprise RBAC (YAML-file based only; live IdP certification external)
- Authoritative remote ledger / WORM Object Lock on live infra (adapters + mocked tests only)
- Scientific ground truth from quality proxies (AS-07 calibration labels are not adjudicated error rates)

See [trusted_boundary.md](trusted_boundary.md), [limitations.md](limitations.md),
[definition_of_done.md](definition_of_done.md), and normative non-claims in
[ADR-0001](adr/0001-institutional-review-boundaries.md) /
[ADR-0010](adr/0010-institutional-pilot-release-boundaries.md).
