# Runbook: Identity and RBAC

## Purpose

Bind reviewers and service principals to institutional identity assurance (IAL)
and org RBAC without bypassing fail-closed production gates.

## In-repo controls

- `policy/minimum_identity_assurance.yaml` — minimum IAL by scope
- `policy/org_rbac.yaml` — tenant membership and role permissions
- `policy/identity_mapping.yaml` — IdP subject → reviewer / role mapping
- REST: authenticated principal is authoritative; spoofable `X-Scope-*` headers
  are non-authoritative

## Steps

1. Configure OIDC (`SCOPE_OIDC_JWKS_URL` or `SCOPE_OIDC_PUBLIC_KEY_PEM`) **or**
   keep pilot on file-backed reviewers with registry keys (not a live IdP claim).
2. Set tenant map: `SCOPE_TENANT_POLICY_MAP` / `SCOPE_TENANT_AUTH_MAP`.
3. Ensure production path rejects IAL0 unless `SCOPE_ALLOW_DEV_IAL0` (dev only).
4. For independence (AS-02), decisions must carry a complete `independence`
   block on production / execution-adjacent modes.
5. Verify offline adversarial coverage:

   ```bash
   pytest tests/test_as02_reviewer_independence.py tests/test_ws5_institutional_identity.py -q
   ```

## Live IdP (external)

Directory sync, SAML sidecars, and JWKS rotation remain institutional
responsibilities. In-repo adapters are reference-grade. Do not market live IdP
certification from offline gates alone.

## Fail closed

- Missing IdP configuration in production REST → refuse startup
- Unknown reviewer / wrong role vs `required_review_roles` → reject decision
- Shadow / read-only modes cannot issue authorizing grants (AS-03)

See [identity_assurance.md](../identity_assurance.md) and
[rbac_scope_authority.md](../rbac_scope_authority.md).
