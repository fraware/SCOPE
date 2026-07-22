"""Complete effective authorization trust manifest (SCOPE 2.0)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import yaml

from scope.hash import canonical_json, combine_sha256_hashes
from scope.signing import Signer


def _load_yaml(path: Path) -> Any:
    if not path.exists():
        return None
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _file_hash(data: Any) -> str | None:
    if data is None:
        return None
    digest = hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


MANIFEST_COMPONENTS = (
    "reviewer_roles",
    "role_to_action_matrix",
    "capability_definitions",
    "scope_to_tool_matrix",
    "expiration_rules",
    "decision_options",
    "quality_policy",
    "blocked_tool_severity",
    "domain_overlays",
    "reviewer_key_registry",
    "organization_rbac",
    "identity_claim_mappings",
    "minimum_ial_policy",
    "minimum_sal_policy",
    "delegation_policy",
    "tenant_policy",
    "signing_provider_policy",
    "ledger_delivery_policy",
)


def build_authorization_manifest(policy_dir: str | Path) -> dict[str, Any]:
    """Assemble the effective authorization manifest from policy files."""
    root = Path(policy_dir)
    overlays: dict[str, Any] = {}
    overlay_dir = root / "domain_overlays"
    if overlay_dir.is_dir():
        for path in sorted(overlay_dir.glob("*.yaml")):
            data = _load_yaml(path) or {}
            oid = data.get("overlay_id") or path.stem
            overlays[str(oid)] = data

    capability_defs = _load_yaml(root / "capability_definitions.yaml")
    if capability_defs is None:
        # Derived from approval_scopes until capabilities are fully migrated
        approval = _load_yaml(root / "approval_scopes.yaml") or {}
        capability_defs = {
            "version": approval.get("version"),
            "legacy_hierarchy": approval.get("hierarchy"),
            "semantics": approval.get("semantics"),
            "note": "Derived from approval_scopes.yaml pending full capability catalog",
        }

    components = {
        "reviewer_roles": _load_yaml(root / "reviewer_roles.yaml"),
        "role_to_action_matrix": _load_yaml(root / "role_to_action_matrix.yaml"),
        "capability_definitions": capability_defs,
        "scope_to_tool_matrix": _load_yaml(root / "scope_to_tool_matrix.yaml"),
        "expiration_rules": _load_yaml(root / "expiration_rules.yaml"),
        "decision_options": _load_yaml(root / "decision_options.yaml"),
        "quality_policy": _load_yaml(root / "quality_metrics.yaml"),
        "blocked_tool_severity": _load_yaml(root / "blocked_tool_severity.yaml"),
        "domain_overlays": overlays,
        "reviewer_key_registry": _load_yaml(root / "reviewer_key_registry.yaml"),
        "organization_rbac": _load_yaml(root / "org_rbac.yaml"),
        "identity_claim_mappings": _load_yaml(root / "identity_mapping.yaml"),
        "minimum_ial_policy": _load_yaml(root / "minimum_identity_assurance.yaml"),
        "minimum_sal_policy": _load_yaml(root / "minimum_signing_assurance.yaml"),
        "delegation_policy": _load_yaml(root / "delegation_policy.yaml"),
        "tenant_policy": _load_yaml(root / "tenant_policy.yaml"),
        "signing_provider_policy": _load_yaml(root / "signing_provider_policy.yaml"),
        "ledger_delivery_policy": _load_yaml(root / "ledger_delivery_policy.yaml"),
    }

    component_hashes = {name: _file_hash(value) for name, value in components.items()}
    manifest = {
        "manifest_version": "2.0",
        "components": components,
        "component_hashes": component_hashes,
    }
    digest = hashlib.sha256(canonical_json(manifest).encode("utf-8")).hexdigest()
    manifest["manifest_hash"] = f"sha256:{digest}"
    return manifest


def scope_trust_root_from_manifest(manifest: dict[str, Any]) -> str:
    """``scope_trust_root_hash`` is the digest of the complete authorization manifest."""
    manifest_hash = manifest.get("manifest_hash")
    if not manifest_hash:
        raise ValueError("manifest_hash required")
    return str(manifest_hash)


def provenance_from_manifest(
    manifest: dict[str, Any],
    *,
    signature_key_id: str | None = None,
) -> dict[str, Any]:
    """Hash fields recorded on every decision and grant."""
    hashes = manifest.get("component_hashes") or {}
    return {
        "effective_authorization_policy_hash": manifest.get("manifest_hash"),
        "manifest_hash": manifest.get("manifest_hash"),
        "manifest_signature_key_id": signature_key_id,
        "identity_policy_hash": hashes.get("identity_claim_mappings")
        or hashes.get("minimum_ial_policy"),
        "rbac_policy_hash": hashes.get("organization_rbac"),
        "signing_policy_hash": hashes.get("minimum_sal_policy")
        or hashes.get("signing_provider_policy"),
        "key_registry_hash": hashes.get("reviewer_key_registry"),
        "domain_overlay_hash": hashes.get("domain_overlays"),
        "scope_trust_root_hash": scope_trust_root_from_manifest(manifest),
    }


def sign_manifest(manifest: dict[str, Any], signer: Signer) -> dict[str, Any]:
    """Attach institutional signature over manifest_hash."""
    result = dict(manifest)
    if "manifest_hash" not in result:
        raise ValueError("manifest_hash required before signing")
    result["manifest_signature"] = signer.sign(result, "manifest_hash")
    result["manifest_signature_key_id"] = signer.public_key_ref()
    result["manifest_signature_algorithm"] = getattr(signer, "ALGORITHM", "ed25519")
    return result


def combine_legacy_trust_root(policy_hash: str, registry_hash: str, *extra: str) -> str:
    """Backward-compatible combiner used when full manifest is unavailable."""
    return combine_sha256_hashes(policy_hash, registry_hash, *extra)
