# SCOPE-AS-05 repairs

No blocking pre-existing failures were repaired solely to land AS-05. Work builds on AS-04 grant hardening (chain digests, environment, absolute expiration, revocation provenance).

Notes:

1. Consume event type for new writes is `runtime_consume`; SQLite/Postgres consume idempotency indexes accept both `grant_used` and `runtime_consume` (schema migration v4 on SQLite).
2. `record_runtime_violation` now emits canonical `runtime_blocked` with normalized payload; quality metrics still count legacy violation aliases.
3. OVK is intentionally not a CI dependency; see ADR-0007.
