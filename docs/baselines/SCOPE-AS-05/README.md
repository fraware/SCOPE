# SCOPE-AS-05 baseline notes

Principal contract: runtime use reconstructable from stable audit events including PF/PCS refs (ADR-0007).

- Migration: [../../migration_runtime_evidence.md](../../migration_runtime_evidence.md)
- ADR: [../../adr/0007-runtime-evidence-and-ovk-boundary.md](../../adr/0007-runtime-evidence-and-ovk-boundary.md)
- OVK adapter (local fakes only): [../../../adapters/ovk/README.md](../../../adapters/ovk/README.md)
- Repairs: [repairs.md](repairs.md)

New tests: `tests/test_as05_runtime_evidence.py` (offline, deterministic).
Runtime module: `scope/runtime_evidence.py`.
Policy: `policy/runtime_evidence_policy.yaml`.
Schema: `schemas/runtime_evidence_event.schema.json`.
Reconstruction: `scripts/reconstruct_pilot_chain.py --runtime-only`.
