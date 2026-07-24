# AKTA Coordination Checklist (SCOPE 2.2)

Peer work required in the AKTA repository so the mandatory SCOPE↔AKTA wheel interoperability runner can pass. SCOPE implements the runner and fails closed when AKTA strict verify entrypoints or the shared contracts wheel are missing or diverge.

## Required AKTA actions

1. **Delete duplicate algebra.** Remove any local copies of operation rank/covers, envelope containment, constraint evaluators, or grant hash canonicalization that diverge from `scientific-authorization-contracts`.

2. **Pin contracts by wheel hash.** Depend on `scientific-authorization-contracts==2.2.0` with the same SHA-256 as SCOPE's release identity (`docs/release_identity/scientific-authorization-contracts-2.2.0.json`). Do not use editable path overrides on release tags.

3. **Expose strict verify APIs** consumed by the interop runner:
   - Strict grant verify over `CanonicalGrantBytes` (signature + schema + source-chain hashes)
   - Action containment against the granted envelope (covers reachability)
   - Status attestation verify bound to grant hash (sequence / replay rejection)
   - Signed authorization-manifest-v1 verify (exact object bytes)

4. **Consume shared status semantics.** Treat `exhausted` as cardinality fully consumed; `active` may have `use_count > 0` while uses remain. Do not invent parallel enums.

5. **Pass the 14-step interop flow** (wheels only): install contracts → SCOPE → AKTA → Decision/Record/Trigger → packet → signed decision → signed grant → status attestation → AKTA strict verify → containment → evidence independence → consume → new attestation → exhausted rejection.

## Local peer status (sibling checkout)

When `C:\Users\mateo\AKTA` (or `AKTA_REPO_PATH`) is available:

- `akta.scope_interop` entrypoints are implemented (`strict_verify_grant`, `verify_action_containment`, `verify_status_attestation`, `verify_evidence_independence`, `reject_exhausted_use`).
- Vendor tree + `policy/shared_contracts_pin.json` should pin contracts `2.2.0` using the SCOPE wheel digest; `release_signer` may remain PLACEHOLDER until signing keys exist (fail-closed in release modes).
- Run: `python scripts/run_akta_interop_conformance.py` with contracts 2.2.0 + SCOPE + AKTA importable.

## SCOPE-side notes

- The nonempty-repo presence gate in `validate_akta_contract_live` is removed in 2.2.
- Runner entrypoint: `scripts/run_akta_interop_conformance.py` (and/or `tests/test_akta_wheel_interop.py`).
- Independent GitHub repo extraction of contracts is documented under `scientific-authorization-contracts/EXTRACTION.md`; until a remote exists, the in-tree package remains the publishable source of 2.2.0.
