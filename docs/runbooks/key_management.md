# Runbook: Key management

## Purpose

Operate issuer, reviewer-registry, and authorization-manifest keys for the
institutional pilot without claiming HSM/SAL4 certification.

## Key classes

| Key | Use | Storage |
|-----|-----|---------|
| Reviewer Ed25519 | Decision signatures | Reviewer-local; public key in registry |
| Issuer Ed25519 | Grant finalize signatures | `SCOPE_ISSUER_SIGNING_KEY` / verify key |
| Manifest signer | Authorization manifest | `policy/policy_signing_key_registry.yaml` |

## Steps

1. Register reviewer public keys:

   ```bash
   scope key register --reviewer-id <id> --public-key path/to.pub --policy policy/
   ```

2. Generate **dev-only** institutional keys (never production):

   ```bash
   python scripts/generate_dev_institutional_keys.py --out-dir .scope/dev-keys --exports
   ```

3. Point production env at issuer + manifest verify keys (see
   [key_management.md](../key_management.md) and
   [env.institutional.example](../env.institutional.example)).

4. Confirm PCS export embeds `scope_trust_root_hash` when exporting grants.

5. Fixture keys for AS-08 reconstruction use documented seeds under
   `examples/institutional_pilot_as/keys/SEEDS.md` — regenerate only via
   `scripts/build_institutional_pilot_as_fixture.py`.

## Rotation / compromise

1. Mark registry entry `status: rotated_out` or `compromised`.
2. Revoke grants signed under compromised issuer/reviewer material
   ([incident_revoke.md](incident_revoke.md)).
3. Issue new keys; re-sign authorization manifest; redeploy policy bundle.
4. Do not rewrite historical ledger rows or frozen packet bytes.

## Non-claims

Local Ed25519 and attestation-registry hooks are reference-grade. Vendor
KMS/HSM SAL4 certification is external. See [signing_assurance.md](../signing_assurance.md)
and [limitations.md](../limitations.md).
