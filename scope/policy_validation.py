"""Semantic and JSON-Schema validation for SCOPE policy bundles."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from scope.errors import PolicyError

POLICY_SCHEMA_DIR_NAME = "policy_schemas"

CORE_POLICY_FILES = (
    "reviewer_roles.yaml",
    "role_to_action_matrix.yaml",
    "approval_scopes.yaml",
    "scope_to_tool_matrix.yaml",
    "expiration_rules.yaml",
    "decision_options.yaml",
    "quality_metrics.yaml",
    "blocked_tool_severity.yaml",
)

OPTIONAL_POLICY_FILES = (
    "minimum_identity_assurance.yaml",
    "minimum_signing_assurance.yaml",
    "identity_mapping.yaml",
    "org_rbac.yaml",
    "reviewer_key_registry.yaml",
    "reviewer_assignments.yaml",
    "workflow_escalation.yaml",
)


def _load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _schema_for(name: str, schema_dir: Path) -> dict[str, Any] | None:
    stem = name.replace(".yaml", "").replace(".yml", "")
    candidate = schema_dir / f"{stem}.schema.json"
    if candidate.is_file():
        loaded: dict[str, Any] = json.loads(candidate.read_text(encoding="utf-8"))
        return loaded
    # Generic fallback
    generic = schema_dir / "policy_document.schema.json"
    if generic.is_file():
        loaded = json.loads(generic.read_text(encoding="utf-8"))
        return loaded
    return None


def validate_policy_schemas(policy_dir: str | Path) -> list[str]:
    """Validate each policy file against its JSON Schema when available."""
    import jsonschema

    root = Path(policy_dir)
    schema_dir = root / POLICY_SCHEMA_DIR_NAME
    if not schema_dir.is_dir():
        schema_dir = Path(__file__).resolve().parents[1] / "schemas" / "policy"
    errors: list[str] = []
    for name in CORE_POLICY_FILES + OPTIONAL_POLICY_FILES:
        path = root / name
        if not path.exists():
            if name in CORE_POLICY_FILES:
                errors.append(f"Missing required policy file: {name}")
            continue
        schema = _schema_for(name, schema_dir)
        if schema is None:
            continue
        try:
            data = _load_yaml(path)
            jsonschema.validate(instance=data, schema=schema)
        except Exception as exc:
            errors.append(f"{name}: {exc}")
    return errors


def validate_policy_semantics(policy_dir: str | Path) -> list[str]:
    """
    Cross-policy semantic invariant checks.

    Failures must block service startup.
    """
    root = Path(policy_dir)
    errors: list[str] = []

    roles_doc = _load_yaml(root / "reviewer_roles.yaml") or {}
    matrix_doc = _load_yaml(root / "role_to_action_matrix.yaml") or {}
    scopes_doc = _load_yaml(root / "approval_scopes.yaml") or {}
    tools_doc = _load_yaml(root / "scope_to_tool_matrix.yaml") or {}
    expiration_doc = _load_yaml(root / "expiration_rules.yaml") or {}
    ial_doc = _load_yaml(root / "minimum_identity_assurance.yaml") or {}
    sal_doc = _load_yaml(root / "minimum_signing_assurance.yaml") or {}

    roles = set((roles_doc.get("roles") or {}).keys())
    hierarchy = list(scopes_doc.get("hierarchy") or [])
    scope_set = set(hierarchy)
    tool_scopes = tools_doc.get("scopes") or {}
    matrix = matrix_doc.get("matrix") or {}

    # All action types exist / roles referenced exist
    for action, entry in matrix.items():
        if not isinstance(entry, dict):
            errors.append(f"Matrix entry for {action} must be an object")
            continue
        for field in ("required_roles", "primary_roles", "allowed_roles"):
            for role in entry.get(field) or []:
                if role not in roles:
                    errors.append(f"Action {action} references unknown role {role}")

    # All scopes in hierarchy have tool mappings
    for scope in hierarchy:
        if scope not in tool_scopes:
            errors.append(f"Scope {scope} missing from scope_to_tool_matrix")

    # All tools referenced are lists (no accidental non-list wildcards without note)
    known_tools: set[str] = set()
    for scope, entry in tool_scopes.items():
        if scope not in scope_set and scope_set:
            errors.append(f"Tool matrix scope {scope} not in approval hierarchy")
        allowed = entry.get("allowed_tools") or []
        blocked = entry.get("blocked_tools") or []
        if not isinstance(allowed, list) or not isinstance(blocked, list):
            errors.append(f"Scope {scope} tools must be lists")
            continue
        if "*" in allowed and not entry.get("wildcard_explicit"):
            # Wildcard is allowed only with explicit flag to avoid unintended permission
            errors.append(
                f"Scope {scope} uses wildcard allowed_tools without wildcard_explicit: true"
            )
        known_tools.update(t for t in allowed if t != "*")
        known_tools.update(blocked)

    # High-risk capabilities have expiration
    high_risk = set(ial_doc.get("high_risk_scopes") or []) | set(
        sal_doc.get("high_risk_scopes") or []
    )
    defaults = expiration_doc.get("default_expiration") or {}
    for scope in high_risk:
        if scope not in scope_set:
            continue
        entry = defaults.get(scope) or defaults.get("default")
        if not entry or not entry.get("expires_after"):
            errors.append(f"High-risk scope {scope} lacks expiration rule")

    # Roles that can approve scopes reference known scopes
    for role, role_def in (roles_doc.get("roles") or {}).items():
        for scope in role_def.get("can_approve_scopes") or []:
            if scope not in scope_set:
                errors.append(f"Role {role} can_approve unknown scope {scope}")

    # Domain overlays must not silently weaken blocked tools
    overlay_dir = root / "domain_overlays"
    if overlay_dir.is_dir():
        for path in overlay_dir.glob("*.yaml"):
            data = _load_yaml(path) or {}
            for scope, override in (data.get("tool_overrides") or {}).items():
                base_blocked = set((tool_scopes.get(scope) or {}).get("blocked_tools") or [])
                overlay_blocked = set(override.get("blocked_tools") or [])
                removed = base_blocked - overlay_blocked
                if removed and not data.get("explicit_block_exceptions"):
                    errors.append(
                        f"Overlay {path.name} weakens blocked tools for {scope} "
                        f"without explicit_block_exceptions: {sorted(removed)}"
                    )

    return errors


def validate_policy_bundle(policy_dir: str | Path, *, fail_closed: bool = True) -> None:
    """Run schema + semantic validation; raise PolicyError on failure when fail_closed."""
    errors = validate_policy_schemas(policy_dir) + validate_policy_semantics(policy_dir)
    if errors and fail_closed:
        raise PolicyError(
            "Policy bundle failed validation:\n- " + "\n- ".join(errors)
        )
