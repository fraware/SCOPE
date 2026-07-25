# OVK adapter (SCOPE-AS-05)

This package provides **offline conformance hooks** and a **local fake checker**.

- **In-repo machine-checked predicates:** PF-Core obligation export (`adapters/pf_core/`).
- **OVK:** out-of-repo for this release. Do not add a live OVK client or CI dependency here.
- See [ADR-0007](../../docs/adr/0007-runtime-evidence-and-ovk-boundary.md).

Contract tests use `LocalFakeOVKChecker` only.
