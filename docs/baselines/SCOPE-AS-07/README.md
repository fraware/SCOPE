# SCOPE-AS-07 baseline notes

Principal contract: privacy-safe quality aggregates with denominators/missingness; no scientific-truth claims (ADR-0009).

- Migration: [../../migration_quality_metrics.md](../../migration_quality_metrics.md)
- ADR: [../../adr/0009-quality-metrics-privacy-and-calibration.md](../../adr/0009-quality-metrics-privacy-and-calibration.md)
- Metrics docs: [../../quality_metrics.md](../../quality_metrics.md)
- Repairs: [repairs.md](repairs.md)

New tests: `tests/test_as07_quality_metrics.py` (offline, deterministic fixture ledger reconciliation).
Module: `scope/quality.py` (`report_version` `3.0`).
Schema: `schemas/quality_report.schema.json`.

AS-08 (runbooks / full-stack fixture / release gates) is delivered in
[../SCOPE-AS-08/](../SCOPE-AS-08/).
