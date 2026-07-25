# Institutional pilot AS-08 reconstruction fixture

Full-stack offline fixture for SCOPE institutional hardening acceptance:

```text
packet freeze (AS-01)
  -> independence decision (AS-02)
  -> review_mode=bounded_execution_grant grant (AS-03/04)
  -> preflight + atomic consume (AS-05)
  -> PF obligation + PCS release_manifest (AS-05)
  -> outcome_link + reviewer_reflection (AS-06)
```

Quality metrics (AS-07) are covered by `tests/test_as07_quality_metrics.py` and
are not claimed as scientific truth from this fixture.

## Reconstruct

```bash
python scripts/reconstruct_pilot_chain.py \
  --pilot-dir examples/institutional_pilot_as \
  --institutional-stack
```

Offline gates (AS-01..AS-08 tests + this fixture):

```bash
python scripts/run_institutional_offline_gates.py
```

## Regenerate

Private keys are derived from fixed seeds (see `keys/SEEDS.md`). Regenerating
rewrites artifact IDs and checksums:

```bash
python scripts/build_institutional_pilot_as_fixture.py
```

## External gaps

This fixture does **not** include live IdP, WORM Object Lock, or remote ledger
services. Those remain institutional external dependencies (ADR-0010).
