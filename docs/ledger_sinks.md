# Ledger sinks: local append, WORM, and verified remote

## Local append (not WORM)

`LocalAppendSink` appends JSON lines to a local file. Compatibility fields
`worm_seq` / `worm_ack` are **legacy aliases** and must not be marketed as WORM.

## S3 Object Lock WORM (reference adapter)

`S3ObjectLockWormSink`:

- Invokes `put_object` with `ObjectLockMode` and `ObjectLockRetainUntilDate`
- Optionally sets legal hold (`SCOPE_LEDGER_S3_WORM_LEGAL_HOLD`)
- Confirms retention via `get_object_retention` (fail-closed on mismatch)

**Verified in unit tests (mocked botocore):** lock API invocation, legal hold,
confirmation failure path.

**Requires live AWS for certification:** Object-Lock-enabled bucket, IAM, and
proof that COMPLIANCE retention cannot be shortened or objects deleted.

Env:

- `SCOPE_LEDGER_S3_WORM_BUCKET`
- `SCOPE_LEDGER_S3_WORM_PREFIX`
- `SCOPE_LEDGER_S3_WORM_MODE` (`COMPLIANCE` or `GOVERNANCE`)
- `SCOPE_LEDGER_S3_WORM_RETAIN_DAYS`
- `SCOPE_LEDGER_S3_WORM_LEGAL_HOLD`

## Verified remote ledger

`VerifiedRemoteSink` with `SCOPE_LEDGER_VERIFIED_REMOTE=true`:

- Requires ack: event/batch digest, merkle root, remote signer key ID, signature,
  timestamp, sequence
- Verifies Ed25519 signature over canonical ack payload
- Verifies Merkle inclusion when digest differs from event hash
- Rejects sequence replay / non-monotonic sequences

Set `SCOPE_LEDGER_REMOTE_VERIFY_KEY` to the remote Ed25519 public key PEM.

Authoritative mode (`SCOPE_LEDGER_AUTHORITATIVE_REMOTE=true`) fail-closes
high-risk events (grant issue/revoke) when remote delivery is unavailable.
