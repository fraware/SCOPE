"""P1-14: registry-based JSON Schema resolution against installed wheel schemas."""

from __future__ import annotations

import jsonschema
from scientific_authorization_contracts import (
    AuthorizationEnvelope,
    contracts_schema_registry,
    load_grant_profile_schema,
    load_schema,
    validate_against_schema,
)


def test_institutional_grant_schema_refs_envelope_manifest_status() -> None:
    schema = load_grant_profile_schema("institutional")
    defs = schema.get("$defs") or {}
    assert "authorization_envelope" in defs
    assert defs["authorization_envelope"].get("$ref") == (
        "authorization_envelope.v2.schema.json"
    )
    assert defs["authorization_manifest"].get("$ref") == (
        "authorization_manifest.v1.schema.json"
    )
    assert defs["grant_status"].get("$ref") == "scope_grant_status.v1.schema.json"
    auth = (schema.get("properties") or {}).get("authorization") or {}
    envelope = (auth.get("properties") or {}).get("authorization_envelope") or {}
    assert envelope.get("$ref") == "#/$defs/authorization_envelope"


def test_contracts_schema_registry_resolves_refs() -> None:
    registry = contracts_schema_registry()
    assert registry is not None
    envelope = load_schema("authorization_envelope.v2.schema.json")
    # Minimal valid envelope against the installed schema via registry.
    instance = AuthorizationEnvelope(
        family="protocol",
        operation="draft",
        target={"type": "protocol", "protocol_id": "protocol-v3"},
        allowed_tools=["protocol_editor.draft_change"],
    ).to_dict()
    validator = jsonschema.Draft202012Validator(envelope, registry=registry)
    validator.validate(instance)


def test_validate_against_schema_helper() -> None:
    status = {
        "grant_id": "g1",
        "status": "active",
        "checked_at": "2026-01-01T00:00:00Z",
        "cardinality_remaining": 1,
        "use_count": 0,
    }
    validate_against_schema(status, "scope_grant_status.v1.schema.json")
