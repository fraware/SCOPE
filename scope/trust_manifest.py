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


def _load_contract_vocabularies() -> dict[str, Any]:
    """Executable authorization semantics from scientific-authorization-contracts."""
    from scope.contract_loader import (
        authorization_schema_provenance,
        capability_families,
        constraint_types,
        expiration_events,
        family_operations,
        responsibility_rank,
        target_types,
    )

    provenance = authorization_schema_provenance()
    return {
        "capability_families": sorted(capability_families()),
        "operation_partial_orders": family_operations(),
        "responsibility_ranks": responsibility_rank(),
        "constraint_type_schemas": constraint_types(),
        "target_type_schemas": sorted(target_types()),
        "expiration_vocabulary": sorted(expiration_events()),
        "authorization_schema_provenance": provenance,
        # Explicit trust-root bindings (WS11) — also nested in provenance.
        "contracts_package_version": provenance.get("contracts_package_version"),
        "contracts_package_hash": provenance.get("contracts_package_hash"),
        "envelope_schema_hash": provenance.get("authorization_schema_hash"),
        "grant_schema_hash": provenance.get("grant_schema_hash"),
        "grant_status_schema_hash": provenance.get("grant_status_schema_hash"),
        "capability_families_vocab_hash": provenance.get("capability_families_vocab_hash"),
        "operations_vocab_hash": provenance.get("operations_vocab_hash"),
        "constraint_types_vocab_hash": provenance.get("constraint_types_vocab_hash"),
        "target_types_vocab_hash": provenance.get("target_types_vocab_hash"),
        "expiration_events_vocab_hash": provenance.get("expiration_events_vocab_hash"),
        "runtime_evaluator_registry_hash": provenance.get("runtime_evaluator_registry_hash"),
    }


MANIFEST_COMPONENTS = (
    "reviewer_roles",
    "role_to_action_matrix",
    "capability_definitions",
    "scope_to_tool_matrix",
    "expiration_rules",
    "decision_options",
    "quality_policy",
    "blocked_tool_parameters",
    "domain_overlays",
    "reviewer_key_registry",
    "policy_signing_key_registry",
    "organization_rbac",
    "revocation_policy",
    "identity_claim_mappings",
    "minimum_ial_policy",
    "minimum_sal_policy",
    "delegation_policy",
    "tenant_policy",
    "signing_provider_policy",
    "ledger_delivery_policy",
    # Contract-owned executable semantics (P1-A / WS11)
    "capability_families",
    "operation_partial_orders",
    "responsibility_ranks",
    "constraint_type_schemas",
    "target_type_schemas",
    "expiration_vocabulary",
    "authorization_schema_provenance",
    "contracts_package_version",
    "contracts_package_hash",
    "envelope_schema_hash",
    "grant_schema_hash",
    "grant_status_schema_hash",
    "capability_families_vocab_hash",
    "operations_vocab_hash",
    "constraint_types_vocab_hash",
    "target_types_vocab_hash",
    "expiration_events_vocab_hash",
    "runtime_evaluator_registry_hash",
)


def build_authorization_manifest(policy_dir: str | Path) -> dict[str, Any]:
    """Assemble the effective authorization manifest from policy + contracts."""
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
        approval = _load_yaml(root / "approval_scopes.yaml") or {}
        capability_defs = {
            "version": approval.get("version"),
            "legacy_hierarchy": approval.get("hierarchy"),
            "semantics": approval.get("semantics"),
            "note": "Derived from approval_scopes.yaml pending full capability catalog",
        }

    contract_vocab = _load_contract_vocabularies()

    components = {
        "reviewer_roles": _load_yaml(root / "reviewer_roles.yaml"),
        "role_to_action_matrix": _load_yaml(root / "role_to_action_matrix.yaml"),
        "capability_definitions": capability_defs,
        "scope_to_tool_matrix": _load_yaml(root / "scope_to_tool_matrix.yaml"),
        "expiration_rules": _load_yaml(root / "expiration_rules.yaml"),
        "decision_options": _load_yaml(root / "decision_options.yaml"),
        "quality_policy": _load_yaml(root / "quality_metrics.yaml"),
        "blocked_tool_parameters": _load_yaml(root / "blocked_tool_parameters.yaml"),
        "domain_overlays": overlays,
        "reviewer_key_registry": _load_yaml(root / "reviewer_key_registry.yaml"),
        "policy_signing_key_registry": _load_yaml(
            root / "policy_signing_key_registry.yaml"
        ),
        "organization_rbac": _load_yaml(root / "org_rbac.yaml"),
        "revocation_policy": _load_yaml(root / "revocation_policy.yaml"),
        "identity_claim_mappings": _load_yaml(root / "identity_mapping.yaml"),
        "minimum_ial_policy": _load_yaml(root / "minimum_identity_assurance.yaml"),
        "minimum_sal_policy": _load_yaml(root / "minimum_signing_assurance.yaml"),
        "delegation_policy": _load_yaml(root / "delegation_policy.yaml"),
        "tenant_policy": _load_yaml(root / "tenant_policy.yaml"),
        "signing_provider_policy": _load_yaml(root / "signing_provider_policy.yaml"),
        "ledger_delivery_policy": _load_yaml(root / "ledger_delivery_policy.yaml"),
        **contract_vocab,
    }

    component_hashes = {name: _file_hash(value) for name, value in components.items()}
    from scientific_authorization_contracts.manifest import (
        MANIFEST_VERSION,
        build_shared_contract_block,
    )

    shared = build_shared_contract_block()
    # Shared signed object (directive vocabulary). Policy/registry hashes nest under
    # policies/registries; no renames after signing.
    policies = {
        name: {"hash": component_hashes.get(name)}
        for name in (
            "reviewer_roles",
            "role_to_action_matrix",
            "capability_definitions",
            "scope_to_tool_matrix",
            "expiration_rules",
            "decision_options",
            "quality_policy",
            "blocked_tool_parameters",
            "domain_overlays",
            "organization_rbac",
            "revocation_policy",
            "identity_claim_mappings",
            "minimum_ial_policy",
            "minimum_sal_policy",
            "delegation_policy",
            "tenant_policy",
            "signing_provider_policy",
            "ledger_delivery_policy",
        )
        if component_hashes.get(name)
    }
    registries = {
        name: {"hash": component_hashes.get(name)}
        for name in (
            "reviewer_key_registry",
            "policy_signing_key_registry",
        )
        if component_hashes.get(name)
    }
    schemas = {
        "authorization_envelope": shared.get("envelope_schema_hash"),
        "scope_grant": shared.get("grant_schema_hash"),
        "scope_grant_status": shared.get("grant_status_schema_hash"),
    }
    vocabularies = {
        "capability_families": shared.get("capability_families_vocab_hash"),
        "operations": shared.get("operations_vocab_hash"),
        "constraint_types": shared.get("constraint_types_vocab_hash"),
        "target_types": shared.get("target_types_vocab_hash"),
        "expiration_events": shared.get("expiration_events_vocab_hash"),
    }
    manifest = {
        "manifest_version": MANIFEST_VERSION,
        "shared_contract": shared,
        "schemas": schemas,
        "vocabularies": vocabularies,
        "policies": policies,
        "registries": registries,
        # SCOPE-local expanded view for provenance / startup diffs (not renamed after sign).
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
    key_id = signature_key_id or manifest.get("manifest_signature_key_id")
    return {
        "effective_authorization_policy_hash": manifest.get("manifest_hash"),
        "manifest_hash": manifest.get("manifest_hash"),
        "authorization_manifest_hash": manifest.get("manifest_hash"),
        "authorization_manifest_signing_key_id": key_id,
        "manifest_signature_key_id": key_id,
        "identity_policy_hash": hashes.get("identity_claim_mappings")
        or hashes.get("minimum_ial_policy"),
        "rbac_policy_hash": hashes.get("organization_rbac"),
        "signing_policy_hash": hashes.get("minimum_sal_policy")
        or hashes.get("signing_provider_policy"),
        "key_registry_hash": hashes.get("reviewer_key_registry"),
        "policy_signing_key_registry_hash": hashes.get("policy_signing_key_registry"),
        "domain_overlay_hash": hashes.get("domain_overlays"),
        "capability_families_hash": hashes.get("capability_families"),
        "operation_partial_orders_hash": hashes.get("operation_partial_orders"),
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
