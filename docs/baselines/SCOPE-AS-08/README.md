# SCOPE-AS-08 baseline notes

Principal contract: independent reconstruction of a full-stack institutional
fixture + runbooks (ADR-0010).

- ADR: [../../adr/0010-institutional-pilot-release-boundaries.md](../../adr/0010-institutional-pilot-release-boundaries.md)
- Runbooks: [../../runbooks/](../../runbooks/)
- Fixture: [../../../examples/institutional_pilot_as/](../../../examples/institutional_pilot_as/)
- Offline gates: `scripts/run_institutional_offline_gates.py`
- Reconstruction: `scripts/reconstruct_pilot_chain.py --pilot-dir examples/institutional_pilot_as --institutional-stack`
- Fixture builder: `scripts/build_institutional_pilot_as_fixture.py`
- Tests: `tests/test_as08_institutional_pilot_release.py`
- Repairs: [repairs.md](repairs.md)
- Results: [ci_results.md](ci_results.md)

## Git revision (at capture)

```text
8e0c9da1f96447660f7bec75bb2489ba3910882f
```

Command: `git rev-parse HEAD` (base commit before AS-08 working tree changes).

## Toolchain

| Tool | Version |
|------|---------|
| Python | 3.12.10 |
| pytest | 8.2.0 |
| ruff | 0.11.2 (env) |
| mypy | 1.17.1 |

## Acceptance mapping (closed in-repo)

| Criterion | Closed by |
|-----------|-----------|
| Immutable packet per review | AS-01 |
| Reviewer independence evidence | AS-02 |
| Shadow cannot authorize | AS-03 |
| Grants bound to approved action | AS-04 (+ AS-01 digests) |
| Runtime reconstructable | AS-05 |
| Outcomes append-only | AS-06 |
| Metrics without scientific truth claims | AS-07 |
| Pilot release + reconstruction | AS-08 |

## External gaps (not claimed)

- Live institutional IdP / JWKS directory
- Live AWS Object Lock WORM certification
- Live remote ledger service
- Live sibling AKTA/PF/PCS repos (optional fail-closed via `SCOPE_REQUIRE_LIVE_CONTRACTS`)
