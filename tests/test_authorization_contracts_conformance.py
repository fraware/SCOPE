"""Conformance suite for scientific-authorization-contracts."""

from __future__ import annotations

import jsonschema
import pytest

from scope.authorization_envelope import (
    AuthorizationEnvelope,
    EnvelopeConflictError,
    envelope_intersection,
    envelope_is_narrower,
)
from scope.contract_loader import (
    ENVELOPE_SCHEMA_NAME,
    authorization_envelope_schema_hash,
    authorization_schema_provenance,
    load_conformance_cases,
    load_contract_schema,
)


def test_schema_hash_stable() -> None:
    h = authorization_envelope_schema_hash()
    assert h.startswith("sha256:")
    assert len(h) == len("sha256:") + 64
    assert authorization_schema_provenance()["authorization_schema_hash"] == h


def test_positive_conformance() -> None:
    schema = load_contract_schema(ENVELOPE_SCHEMA_NAME)
    for case in load_conformance_cases("positive"):
        jsonschema.validate(instance=case["envelope"], schema=schema)
        env = AuthorizationEnvelope.from_dict(case["envelope"])
        assert env.envelope_version == "scientific-authorization-envelope-v2"


def test_negative_conformance() -> None:
    schema = load_contract_schema(ENVELOPE_SCHEMA_NAME)
    for case in load_conformance_cases("negative"):
        with pytest.raises((jsonschema.ValidationError, Exception)):
            jsonschema.validate(instance=case["envelope"], schema=schema)


def test_narrowing_conformance() -> None:
    for case in load_conformance_cases("narrowing"):
        inner = AuthorizationEnvelope.from_dict(case["inner"])
        outer = AuthorizationEnvelope.from_dict(case["outer"])
        assert envelope_is_narrower(inner, outer)


def test_conflict_conformance() -> None:
    for case in load_conformance_cases("conflicts"):
        left = AuthorizationEnvelope.from_dict(case["left"])
        right = AuthorizationEnvelope.from_dict(case["right"])
        with pytest.raises(EnvelopeConflictError) as exc:
            envelope_intersection(left, right)
        assert exc.value.conflict.get("type") == case.get("conflict_type", "family_mismatch")
        assert exc.value.conflict.get("result") == "incomparable"
