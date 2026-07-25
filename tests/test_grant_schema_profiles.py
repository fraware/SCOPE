"""WS9 grant schema profile tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from scientific_authorization_contracts import (
    GRANT_PROFILE_DEVELOPMENT,
    GRANT_PROFILE_INSTITUTIONAL,
    grant_profile_schema_name,
    load_grant_profile_schema,
)
from scope import ScopeEngine
from scope.errors import GrantValidationError
from scope.grant_finalizer import thaw_grant
from scope.grant_profiles import resolve_grant_profile, validate_grant_against_profile
from scope.signing import Ed25519Signer
from tests.grant_hardening_helpers import institutional_envelope_dict
from tests.independence_helpers import independence_reviewer

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"


def test_grant_profile_schema_names() -> None:
    assert grant_profile_schema_name("development") == f"{GRANT_PROFILE_DEVELOPMENT}.schema.json"
    assert (
        grant_profile_schema_name("institutional")
        == f"{GRANT_PROFILE_INSTITUTIONAL}.schema.json"
    )
    assert load_grant_profile_schema("development")["title"]
    assert load_grant_profile_schema("institutional")["title"]


def test_unsigned_grant_uses_development_profile() -> None:
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "protocol_draft",
            "rationale": "ok",
        },
    )
    grant = thaw_grant(engine.issue_grant(packet, decision))
    assert resolve_grant_profile(grant=grant) == "development"
    validate_grant_against_profile(grant, profile="development")


def test_signed_grant_validates_institutional_profile(tmp_path) -> None:
    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    signer = Ed25519Signer(key)
    registry = {
        "version": "test-registry-v1",
        "reviewers": {
            "r1": {
                "public_key_ref": signer.public_key_ref(),
                "public_key_file": str(pub),
                "status": "active",
                "identity_assurance_floor": "IAL3",
                "tenant_id": "lab-a",
            }
        },
    }
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {
            "genomics_lab": {
                "tenant_id": "lab-a",
                "members": {"r1": {"roles": ["protocol_owner"]}},
            }
        },
        "delegations": [],
        "role_permissions": {
            "protocol_owner": {
                "can_submit_decisions": True,
                "can_vote_in_session": True,
            }
        },
    }
    (policy_dir / "org_rbac.yaml").write_text(yaml.safe_dump(org_rbac), encoding="utf-8")
    engine = ScopeEngine.from_policy_dir(policy_dir, tenant_id="lab-a")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        independence_reviewer("r1"),
        {
            "type": "approve_narrower_scope",
            "approved_scope": "protocol_draft",
            "approved_authorization_envelope": institutional_envelope_dict(
                engine.policy, "protocol_draft"
            ),
            "rationale": "ok",
        },
    )
    signed = engine.sign_decision(decision, signer)
    grant = thaw_grant(
        engine.issue_grant(packet, signed, issuer_signer=Ed25519Signer(issuer_key))
    )
    validate_grant_against_profile(grant, profile="institutional")
    assert grant["authorization"]["authorization_envelope"]
    assert grant["issuer"]["issuer_key_id"]
    assert grant["provenance"]["authorization_manifest_hash"]
    assert grant["provenance"]["identity_assurance_level"]
    assert grant["provenance"]["signing_assurance_level"]


def test_institutional_profile_rejects_unsigned_grant() -> None:
    engine = ScopeEngine.from_policy_dir(POLICY)
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "protocol_draft",
            "rationale": "ok",
        },
    )
    grant = thaw_grant(engine.issue_grant(packet, decision))
    with pytest.raises(GrantValidationError, match="institutional"):
        validate_grant_against_profile(grant, profile="institutional")
