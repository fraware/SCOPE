"""Grant schema profile selection and validation (WS9)."""

from __future__ import annotations

from typing import Any, Literal

import jsonschema

from scope.config import is_production_mode
from scope.errors import GrantValidationError
from scope.schema_util import _schema_registry

GrantProfile = Literal["development", "institutional"]

PROFILE_SCHEMA_NAMES = {
    "development": "scope-grant-development-v2.schema.json",
    "institutional": "scope-grant-institutional-v2.schema.json",
}


def resolve_grant_profile(
    *,
    profile: GrantProfile | None = None,
    signed: bool | None = None,
    grant: dict[str, Any] | None = None,
) -> GrantProfile:
    """Pick development vs institutional profile."""
    if profile is not None:
        return profile
    if is_production_mode():
        return "institutional"
    if signed is True:
        return "institutional"
    if grant is not None and grant.get("grant_signature"):
        return "institutional"
    return "development"


def load_grant_profile_schema(profile: GrantProfile | None = None) -> dict[str, Any]:
    from scientific_authorization_contracts import load_schema

    resolved = resolve_grant_profile(profile=profile)
    return load_schema(PROFILE_SCHEMA_NAMES[resolved])


def validate_grant_against_profile(
    grant: dict[str, Any],
    *,
    profile: GrantProfile | None = None,
    pre_signature: bool = False,
) -> None:
    """
    Validate a grant against a schema profile.

    ``pre_signature=True`` skips signature-only institutional requirements so the
    finalizer can validate structure before attaching hash/signature.
    """
    from scope.grant_finalizer import thaw_grant
    from scope.session_provenance import validate_session_grant_provenance

    resolved = resolve_grant_profile(profile=profile, grant=None if pre_signature else grant)
    # Frozen grants store lists as tuples; thaw before JSON Schema validation.
    grant_body = thaw_grant(grant)
    provenance = grant_body.get("provenance") or {}
    source = grant_body.get("source") or {}
    validate_session_grant_provenance(provenance, source=source)

    schema = load_grant_profile_schema(resolved)
    if pre_signature and resolved == "institutional":
        # Institutional required list includes crypto fields; validate a softened copy.
        schema = _institutional_pre_signature_schema(schema)

    try:
        validator = jsonschema.Draft202012Validator(schema, registry=_contracts_registry())
        validator.validate(dict(grant_body))
    except jsonschema.ValidationError as exc:
        raise GrantValidationError(
            f"Grant failed {resolved} profile schema validation: {exc.message}"
        ) from exc

    if resolved == "institutional":
        from scope.grant_hardening import validate_institutional_grant_bindings

        validate_institutional_grant_bindings(grant_body)


def _institutional_pre_signature_schema(schema: dict[str, Any]) -> dict[str, Any]:
    softened = dict(schema)
    required = [
        r
        for r in list(schema.get("required") or [])
        if r
        not in {
            "grant_hash",
            "grant_signature",
            "signed_payload_hash",
            "signature_algorithm",
        }
    ]
    softened["required"] = required
    issuer = dict((schema.get("properties") or {}).get("issuer") or {})
    issuer_props = dict(issuer.get("properties") or {})
    # issuer_key_id is attached immediately before hash; allow null at pre-check.
    if "issuer_key_id" in issuer_props:
        issuer_props["issuer_key_id"] = {"type": ["string", "null"], "minLength": 1}
    issuer["properties"] = issuer_props
    issuer_required = [r for r in list(issuer.get("required") or []) if r != "issuer_key_id"]
    if "issuer_identity" not in issuer_required:
        issuer_required.append("issuer_identity")
    issuer["required"] = issuer_required
    props = dict(softened.get("properties") or {})
    props["issuer"] = issuer
    softened["properties"] = props
    return softened


def _contracts_registry():
    """Registry covering SCOPE local schemas and contracts package schemas."""
    import json
    from pathlib import Path

    from referencing import Resource
    from scientific_authorization_contracts import contracts_schema_registry
    from scientific_authorization_contracts.loaders import SCHEMAS_DIR

    from scope.schema_util import schemas_dir

    # Start from installed contracts wheel schemas (preserves $ref composition).
    registry = contracts_schema_registry()
    for root in (Path(SCHEMAS_DIR), schemas_dir()):
        if not root.is_dir():
            continue
        for path in sorted(root.glob("*.json")):
            with path.open(encoding="utf-8") as fh:
                contents = json.load(fh)
            resource = Resource.from_contents(contents)
            registry = registry.with_resource(path.name, resource)
            schema_id = contents.get("$id")
            if schema_id:
                registry = registry.with_resource(str(schema_id), resource)
    return registry
