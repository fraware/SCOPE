"""Institutional identity resolver (SCOPE 2.1 / WS5 + WS7 dependency surface)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import yaml

from scope.errors import ScopeValidationError
from scope.hash import attach_hash, compute_hash, verify_hash
from scope.rbac import load_org_rbac, resolve_effective_roles


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class VerifiedInstitutionalReviewer:
    """Institutionally resolved reviewer identity and active roles."""

    reviewer_id: str
    subject_id: str
    tenant_id: str
    active_roles: tuple[str, ...]
    organizational_unit: str | None
    delegation_ids: tuple[str, ...]
    identity_assurance_level: str
    credential_hash: str
    verified_at: str
    identity_provider: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "reviewer_id": self.reviewer_id,
            "subject_id": self.subject_id,
            "tenant_id": self.tenant_id,
            "active_roles": list(self.active_roles),
            "organizational_unit": self.organizational_unit,
            "delegation_ids": list(self.delegation_ids),
            "identity_assurance_level": self.identity_assurance_level,
            "credential_hash": self.credential_hash,
            "verified_at": self.verified_at,
            "identity_provider": self.identity_provider,
        }


@runtime_checkable
class InstitutionalIdentityResolver(Protocol):
    """Resolve reviewer identity from trusted institutional credentials."""

    def resolve(
        self,
        *,
        reviewer_id: str | None = None,
        claimed_role: str | None = None,
        tenant_id: str | None = None,
        credential: Any = None,
        identity_claims: dict[str, Any] | None = None,
        registry_entry: dict[str, Any] | None = None,
    ) -> VerifiedInstitutionalReviewer:
        """Return a verified institutional reviewer or raise."""
        ...


def load_delegations_file(policy_dir: str | Path) -> dict[str, Any]:
    """Load optional explicit delegation registry (legacy / file-based)."""
    path = Path(policy_dir) / "delegations.yaml"
    if not path.exists():
        return {"delegations": {}}
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if "delegations" not in data:
        data = {"delegations": data if isinstance(data, dict) else {}}
    return data


def _member_unit_and_tenant(
    org_rbac: dict[str, Any], reviewer_id: str
) -> tuple[str | None, str | None]:
    for unit_name, unit in (org_rbac.get("org_units") or {}).items():
        members = (unit or {}).get("members") or {}
        if reviewer_id in members:
            return str(unit_name), (unit or {}).get("tenant_id")
    return None, None


def _active_delegation_ids(org_rbac: dict[str, Any], reviewer_id: str) -> tuple[str, ...]:
    ids: list[str] = []
    now = datetime.now(timezone.utc)
    for delegation in org_rbac.get("delegations") or []:
        if str(delegation.get("granted_to")) != reviewer_id:
            continue
        status = str(delegation.get("status", "active")).lower()
        if status in ("expired", "revoked", "disabled"):
            continue
        valid_until = delegation.get("valid_until")
        if valid_until:
            try:
                if now > datetime.fromisoformat(str(valid_until).replace("Z", "+00:00")):
                    continue
            except ValueError:
                continue
        dlg_id = str(
            delegation.get("delegation_id")
            or delegation.get("delegate_reviewer_id")
            or f"{delegation.get('granted_by')}->{reviewer_id}"
        )
        ids.append(dlg_id)
    return tuple(ids)


class DirectoryIdentityResolver:
    """
    Resolve reviewer identity from institutional directory / org_rbac.yaml.

    Reviewer-key possession alone does not establish institutional role; roles
    come from org membership and active delegations only.
    """

    def __init__(
        self,
        policy_dir: str | Path,
        *,
        default_tenant_id: str | None = None,
        identity_provider: str = "directory",
    ) -> None:
        self.policy_dir = Path(policy_dir)
        self.default_tenant_id = default_tenant_id
        self.identity_provider = identity_provider

    def resolve(
        self,
        *,
        reviewer_id: str | None = None,
        claimed_role: str | None = None,
        tenant_id: str | None = None,
        credential: Any = None,
        identity_claims: dict[str, Any] | None = None,
        registry_entry: dict[str, Any] | None = None,
    ) -> VerifiedInstitutionalReviewer:
        del credential  # optional opaque credential material unused by directory path
        rid = str(reviewer_id or (identity_claims or {}).get("reviewer_id") or "").strip()
        if not rid:
            raise ScopeValidationError("DirectoryIdentityResolver requires reviewer_id")

        org_rbac = load_org_rbac(self.policy_dir)
        unit, unit_tenant = _member_unit_and_tenant(org_rbac, rid)
        roles = sorted(resolve_effective_roles(rid, self.policy_dir))
        delegation_ids = _active_delegation_ids(org_rbac, rid)

        from scope.config import is_production_mode

        # Production grants require a verified org-directory membership (or an
        # active directory delegation). Environment flags must not substitute.
        if is_production_mode() and unit is None and not delegation_ids:
            raise ScopeValidationError(
                f"Production grants require verified organizational-directory "
                f"lookup for reviewer '{rid}'; not found in org directory"
            )

        # Prefer directory/registry tenant facts over caller-supplied hints so
        # expected-tenant checks in verification can detect mismatches.
        resolved_tenant = (
            unit_tenant
            or (registry_entry or {}).get("tenant_id")
            or (identity_claims or {}).get("tenant_id")
            or tenant_id
            or self.default_tenant_id
            or "default"
        )
        subject_id = str(
            (identity_claims or {}).get("sub")
            or (registry_entry or {}).get("subject_id")
            or rid
        )
        # IAL from verified facts only: empty directory roles → IAL1 (key/registry).
        if not roles:
            ial = "IAL2" if identity_claims else "IAL1"
        elif claimed_role:
            from scope.rbac import resolve_effective_roles_with_provenance

            info = resolve_effective_roles_with_provenance(
                rid, claimed_role, self.policy_dir
            )
            ial = "IAL4" if info.get("role_resolution_source") == "delegation" else "IAL3"
        else:
            ial = "IAL3"
        if identity_claims and identity_claims.get("identity_assurance_level") == "IAL4":
            if roles:
                ial = "IAL4"

        material = {
            "reviewer_id": rid,
            "tenant_id": resolved_tenant,
            "roles": roles,
            "provider": self.identity_provider,
        }
        credential_hash = compute_hash(material)

        return VerifiedInstitutionalReviewer(
            reviewer_id=rid,
            subject_id=subject_id,
            tenant_id=str(resolved_tenant),
            active_roles=tuple(roles),
            organizational_unit=unit,
            delegation_ids=delegation_ids,
            identity_assurance_level=ial,
            credential_hash=credential_hash,
            verified_at=_utc_now(),
            identity_provider=self.identity_provider,
        )


def default_identity_resolver(
    policy_dir: str | Path,
    *,
    tenant_id: str | None = None,
) -> DirectoryIdentityResolver:
    """Default production-ready directory resolver bound to a policy tree."""
    return DirectoryIdentityResolver(policy_dir, default_tenant_id=tenant_id)


def _env_flag_true(name: str) -> bool:
    return os.environ.get(name, "").lower() in ("1", "true", "yes", "on")


def verify_signed_service_delegation(
    delegation: dict[str, Any],
    *,
    service_id: str,
    reviewer_id: str,
    public_key_path: str | Path | None = None,
) -> dict[str, Any]:
    """
    Verify a signed service→reviewer delegation artifact.

    Environment flags alone (e.g. ``SCOPE_ALLOW_SERVICE_REVIEWER_SUBSTITUTION``)
    must never authorize reviewer substitution without this signed artifact.
    """
    if _env_flag_true("SCOPE_ALLOW_SERVICE_REVIEWER_SUBSTITUTION") and not delegation:
        raise ScopeValidationError(
            "SCOPE_ALLOW_SERVICE_REVIEWER_SUBSTITUTION alone cannot authorize "
            "reviewer substitution; a signed service delegation artifact is required"
        )
    if not isinstance(delegation, dict) or not delegation:
        raise ScopeValidationError(
            "Service identity reviewer substitution requires a signed "
            "delegation artifact"
        )

    required = ("delegation_id", "service_id", "reviewer_id", "delegation_signature")
    missing = [k for k in required if not delegation.get(k)]
    if missing:
        raise ScopeValidationError(
            "Signed service delegation missing required fields: " + ", ".join(missing)
        )
    if str(delegation.get("service_id")) != str(service_id):
        raise ScopeValidationError(
            f"Service delegation service_id {delegation.get('service_id')!r} "
            f"does not match authenticated service {service_id!r}"
        )
    if str(delegation.get("reviewer_id")) != str(reviewer_id):
        raise ScopeValidationError(
            f"Service delegation reviewer_id {delegation.get('reviewer_id')!r} "
            f"does not match claimed reviewer {reviewer_id!r}"
        )

    status = str(delegation.get("status", "active")).lower()
    if status in ("revoked", "expired", "disabled"):
        raise ScopeValidationError(f"Service delegation is {status}")

    valid_until = delegation.get("valid_until")
    if valid_until:
        try:
            until = datetime.fromisoformat(str(valid_until).replace("Z", "+00:00"))
            if datetime.now(timezone.utc) > until:
                raise ScopeValidationError("Service delegation has expired")
        except ValueError as exc:
            raise ScopeValidationError(
                f"Invalid service delegation valid_until: {valid_until!r}"
            ) from exc

    check = dict(delegation)
    if "delegation_hash" not in check:
        check = attach_hash(check, "delegation_hash")
    elif not verify_hash(check, "delegation_hash"):
        raise ScopeValidationError("Service delegation_hash mismatch")

    key_path = public_key_path or delegation.get("public_key_path") or delegation.get(
        "issuer_public_key_path"
    )
    if key_path is None:
        # Signature presence is still required; without a key we fail closed.
        raise ScopeValidationError(
            "Signed service delegation requires public_key_path for verification"
        )

    from scope.signing import Ed25519PublicVerifier, verify_artifact_signature

    verifier = Ed25519PublicVerifier(Path(str(key_path)))
    check.setdefault("signed_payload_hash", check.get("delegation_hash"))
    # verify_artifact_signature expects reviewer_public_key_ref or issuer_key_id.
    check.setdefault("reviewer_public_key_ref", verifier.public_key_ref())
    if not verify_artifact_signature(
        check,
        verifier,
        hash_field="delegation_hash",
        signature_field="delegation_signature",
    ):
        # Retry with issuer-style key binding for institutional delegations.
        check["issuer"] = {"issuer_key_id": verifier.public_key_ref()}
        if not verify_artifact_signature(
            check,
            verifier,
            hash_field="delegation_hash",
            signature_field="delegation_signature",
        ):
            raise ScopeValidationError(
                "Service delegation signature verification failed"
            )

    return {
        "delegation_id": str(delegation["delegation_id"]),
        "service_id": str(service_id),
        "reviewer_id": str(reviewer_id),
        "delegation_hash": check.get("delegation_hash"),
        "verified_at": _utc_now(),
    }
