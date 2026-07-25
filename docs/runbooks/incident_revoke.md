# Runbook: Incident response and grant revocation

## Purpose

Contain compromised keys, over-broad grants, or misuse without mutating
historical decisions, frozen packets, or prior ledger events.

## Principles

1. **Append-only.** Revocation is a new ledger event (`grant_revoked` / policy
   path id), not an edit of the grant artifact bytes that already shipped.
2. **Fail closed.** Expired, revoked, or digest-mismatched grants must not
   consume.
3. **No shadow reopen.** Do not re-issue authorizing grants from shadow-mode
   artifacts; create a new packet revision and re-review in mode 5.

## Revoke a grant

```bash
scope grant revoke --grant-id <GRANT_ID> --ledger <ledger_path_or_dsn>
```

Engine API: `ScopeEngine.revoke_grant(...)`. Grants embed
`provenance.revocation_policy_id` and `provenance.ledger_revoke_path` (AS-04).

## Suspected compromise

1. Freeze issuance: set production mode / pause REST grant endpoints.
2. Revoke all grants under the compromised reviewer or issuer public key ref.
3. Rotate keys per [key_management.md](key_management.md).
4. Record runtime `revocation_status_observed` evidence on subsequent checks
   (AS-05).
5. Append outcome / reflection notes if executions already occurred (AS-06);
   do not rewrite the original decision.

## Evidence for auditors

- Ledger hash chain: `python scripts/verify_ledger_chain.py`
- Full pilot stack: `python scripts/reconstruct_pilot_chain.py --pilot-dir examples/institutional_pilot_as --institutional-stack`
- Adversarial offline suite: `python scripts/run_institutional_offline_gates.py`

## External escalation

If WORM Object Lock or remote ledger sinks are deployed, confirm legal-hold /
remote ack on the institution's infra. Those certifications are **out of repo**.
See [ledger_sinks.md](../ledger_sinks.md) and [limitations.md](../limitations.md).
