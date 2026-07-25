# Institutional Pilot Guide

This guide supports workshop, funder, and lab pilots of SCOPE **2.2** with
institutional AS hardening (AS-01..AS-08). Start here for workshop flow; use
[runbooks/](runbooks/) for operator procedures and
[definition_of_done.md](definition_of_done.md) for claim boundaries.

## What this pilot proves (and does not)

**In-repo:** frozen review packets, independence evidence, `review_mode` gates,
institutional grant bindings, runtime evidence, append-only outcomes, quality
aggregates with denominators, and offline chain reconstruction.

**External (not claimed):** live IdP certification, WORM Object Lock retention,
remote ledger authority, scientific correctness, or reviewer honesty/competence.

See [ADR-0001](adr/0001-institutional-review-boundaries.md) and
[ADR-0010](adr/0010-institutional-pilot-release-boundaries.md).

## Institutional additions (2.2 + AS)

- **Packet freeze / action chain** — `content_revision`, digests, `action_chain_id` — [migration_action_chain.md](migration_action_chain.md)
- **Reviewer independence evidence** on production / execution-adjacent paths — [migration_reviewer_independence.md](migration_reviewer_independence.md)
- **`review_mode` enforcement** — shadow / read-only cannot issue grants — [migration_review_mode.md](migration_review_mode.md), [pilot_sequence.md](pilot_sequence.md)
- **Institutional grant hardening** — chain, digests, environment, revocation — [migration_grant_hardening.md](migration_grant_hardening.md)
- **Runtime evidence + PF/PCS refs** — [migration_runtime_evidence.md](migration_runtime_evidence.md)
- **Append-only outcomes / reflections** — [migration_outcome_feedback.md](migration_outcome_feedback.md)
- **Quality metrics v3.0** (process/calibration proxies only) — [quality_metrics.md](quality_metrics.md)
- **AKTA one-shot / session path** — [akta_review_contract.md](akta_review_contract.md)
- **Identity / signing assurance** — [identity_assurance.md](identity_assurance.md), [signing_assurance.md](signing_assurance.md)

## Pilot posture

- Use SCOPE for structured review coordination and bounded grants
- Treat rendered packets and PCS exports as audit artifacts, not certifications
- Keep reviewer keys local; distribute public keys to auditors only
- Enable production mode (`SCOPE_PRODUCTION_MODE=true`) for grant enforcement
- Advance stages per [pilot_sequence.md](pilot_sequence.md); do not replay shadow decisions into mode 5

## Workshop flow (90 minutes)

1. **AKTA evaluation** — Present a scientific action; AKTA emits record + review trigger
2. **SCOPE packet** — `scope packet create` or `scope akta review` for one-shot packet/decision/grant
3. **Review** — Reviewers read rendered packet (permits/denies, checklist, warnings)
4. **Decision** — `scope decision submit` with independence block when required
5. **Sign** — `scope decision sign` with pilot reviewer key
6. **Grant** — `scope grant issue` with signed decision (mode 4/5 only)
7. **Verify** — `scope verify --public-key` for auditor demonstration
8. **Export / reconstruct** — PCS bundle; offline gates for custody demo

Sample artifacts: [examples/institutional_pilot/](../examples/institutional_pilot/).
Full-stack AS-08 reconstruction fixture: [examples/institutional_pilot_as/](../examples/institutional_pilot_as/).
Operator runbooks: [runbooks/](runbooks/). Offline gates:

```bash
python scripts/run_institutional_offline_gates.py
```

v0.8 pilot pack (historical scenarios): [examples/pilot/](../examples/pilot/).

## Multi-reviewer pilot (A6)

Use persistent session storage so votes survive process restarts:

```bash
scope review session create --packet packet.json --out session.json \
  --session-store json --session-dir ./pilot_sessions
```

Collect votes from required roles, then issue grant from session under an authorizing
`review_mode`.

## Funder reporting

Export quality report from ledger:

```bash
scope quality report --ledger pilot_events.jsonl --out quality_report.json \
  --queue-dir .scope/queues
```

Report includes reviewer metrics, warnings, queue counts, and event counts.
Metrics describe process quality and calibration proxies — not scientific validity.
See [quality_metrics.md](quality_metrics.md).

## Lab integration checklist

- [ ] Policy YAML reviewed and version-pinned
- [ ] Reviewer roles mapped to lab personnel
- [ ] Ed25519 keypairs generated per reviewer role; public keys registered
- [ ] Authorization manifest signed for production mode
- [ ] `review_mode` chosen deliberately (default production: read-only)
- [ ] PF-Core runtime configured to enforce grant obligations
- [ ] Ledger path configured (`SCOPE_LEDGER_PATH` or Postgres DSN)
- [ ] Ledger delivery mode set for institutional risk tolerance
- [ ] Session store directory secured (if using json/sqlite)
- [ ] Offline gates green: `python scripts/run_institutional_offline_gates.py`
- [ ] Pilot limitations documented to participants (no live IdP/WORM claims)

## Limitations

See [limitations.md](limitations.md). Pilots should not rely on SCOPE for full
enterprise IdP, live directory sync, biosecurity clearance, or clinical oversight.

## Related docs

- [runbooks/](runbooks/) — deployment, identity, keys, review ops, incident/revoke
- [adr/0010-institutional-pilot-release-boundaries.md](adr/0010-institutional-pilot-release-boundaries.md) — AS-08 claim boundary
- [pilot_sequence.md](pilot_sequence.md) — staged deployment
- [reviewer_guide.md](reviewer_guide.md) — role-specific guidance
- [trusted_boundary.md](trusted_boundary.md) — trust assumptions
- [akta_scope_demo.md](akta_scope_demo.md) — full cross-repo demo
- [key_management.md](key_management.md) — key registry workflow
