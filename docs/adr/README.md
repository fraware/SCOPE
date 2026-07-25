# Architecture Decision Records

| ID | Title | Status |
|----|-------|--------|
| [0000](0000-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0001](0001-institutional-review-boundaries.md) | Institutional review boundaries | Accepted |
| [0002](0002-frozen-contracts-baseline.md) | Frozen contracts baseline | Accepted |
| [0003](0003-packet-content-revision-and-freeze.md) | Packet content revision and freeze | Accepted |
| [0004](0004-reviewer-independence-evidence.md) | Reviewer independence evidence bounds | Accepted |
| [0005](0005-pilot-review-mode-enforcement.md) | Pilot review_mode enforcement | Accepted |
| [0006](0006-institutional-grant-hardening.md) | Institutional grant hardening | Accepted |
| [0007](0007-runtime-evidence-and-ovk-boundary.md) | Runtime evidence export and OVK boundary | Accepted |
| [0008](0008-outcome-feedback-append-only.md) | Outcome feedback append-only artifacts | Accepted |
| [0009](0009-quality-metrics-privacy-and-calibration.md) | Quality metrics privacy and calibration proxies | Accepted |
| [0010](0010-institutional-pilot-release-boundaries.md) | Institutional pilot release boundaries | Accepted |

Baseline evidence for this tree: [../baselines/SCOPE-AS-00/](../baselines/SCOPE-AS-00/) … [../baselines/SCOPE-AS-08/](../baselines/SCOPE-AS-08/).

Related operator docs: [../runbooks/](../runbooks/), [../pilot_sequence.md](../pilot_sequence.md),
[../definition_of_done.md](../definition_of_done.md), [../limitations.md](../limitations.md).

Offline gates (AS-01..AS-08 + reconstruction):

```bash
python scripts/run_institutional_offline_gates.py
```

Process: new semantics require a new ADR; accepted ADRs are immutable except non-semantic typo fixes (see ADR-0000).
