# Signing Assurance (SAL)

SCOPE records signing assurance levels on decision and grant provenance.

## Levels

| Level | Meaning |
|-------|---------|
| SAL0 | Unsigned artifact |
| SAL1 | Local PEM (`LocalPemProvider`) with valid Ed25519 signature |
| SAL2 | `EnvKeyProvider` (environment key path) |
| SAL3 | `RegistryKeyProvider` with reviewer_id binding, or KMS without attestation |
| SAL4 | KMS/HSM with local signature verify **and** verified attestation registry entry |

## Policy

`policy/minimum_signing_assurance.yaml` defines production minimums:

- Default minimum: SAL1
- High-risk scopes (e.g. `robot_queue_submission`): SAL3

Production mode enforces minimum SAL at grant issue.

## SAL4 attestation (reference-grade)

`scope/kms_attestation.py` verifies:

- provider, key ID, algorithm
- certificate hash and attestation hash integrity
- status not revoked/compromised/disabled/rotated_out
- optional not_before / not_after window

Configure `SCOPE_KMS_ATTESTATION_REGISTRY` to a JSON registry. Configure
`SCOPE_KMS_PUBLIC_KEY_PATH` for local signature verification of KMS-produced
signatures (`KmsHttpSigner.verify`).

Live vendor KMS/HSM certification remains outside this repository.

## Operational risk

`EnvKeyProvider` emits CLI and log warnings about environment key path exposure.
Prefer registry-bound (SAL3) or attested KMS/HSM (SAL4) for production.

## Related documentation

- [key_management.md](key_management.md) — signing providers and key registry
- [trusted_boundary.md](trusted_boundary.md) — production mode enforcement
- [release_manifest.json](release_manifest.json) — dependency pins
