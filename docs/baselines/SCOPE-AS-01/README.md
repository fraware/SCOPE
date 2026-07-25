# SCOPE-AS-01 baseline notes

Base commit (AS-00): `8e0c9da1f96447660f7bec75bb2489ba3910882f`

Principal contract: global `action_chain_id` + freeze-profile packets with `content_revision` (ADR-0003).

- Migration: [../../migration_action_chain.md](../../migration_action_chain.md)
- ADR: [../../adr/0003-packet-content-revision-and-freeze.md](../../adr/0003-packet-content-revision-and-freeze.md)
- Repairs that unblocked this work: [repairs.md](repairs.md)

New tests: `tests/test_as01_packet_freeze.py` (offline, deterministic).
