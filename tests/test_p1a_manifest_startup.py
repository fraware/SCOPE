"""P1-A: signed authorization manifest startup + decision/grant binding."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from scope import ScopeEngine
from scope.errors import ScopeValidationError
from scope.manifest_startup import (
    production_manifest_required,
    verify_startup_authorization_manifest,
    write_signed_manifest,
)
from scope.scopes import envelope_for_scope
from scope.signing import Ed25519Signer
from scope.trust_manifest import MANIFEST_COMPONENTS, build_authorization_manifest
from tests.manifest_helpers import install_signed_manifest

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"
EX = ROOT / "examples" / "protocol_change_review"


def test_manifest_includes_contract_vocabularies() -> None:
    manifest = build_authorization_manifest(POLICY)
    components = manifest["components"]
    for name in (
        "capability_families",
        "operation_partial_orders",
        "responsibility_ranks",
        "constraint_type_schemas",
        "target_type_schemas",
        "expiration_vocabulary",
        "authorization_schema_provenance",
        "policy_signing_key_registry",
        "contracts_package_version",
        "contracts_package_hash",
        "envelope_schema_hash",
        "grant_schema_hash",
        "grant_status_schema_hash",
        "runtime_evaluator_registry_hash",
    ):
        assert name in components
        assert name in MANIFEST_COMPONENTS
    assert "protocol" in components["capability_families"]
    assert "draft" in components["operation_partial_orders"]["protocol"]
    assert components["responsibility_ranks"]
    assert components["contracts_package_version"]
    assert str(components["contracts_package_hash"]).startswith("sha256:")
    assert str(components["runtime_evaluator_registry_hash"]).startswith("sha256:")


def test_startup_manifest_matches_rebuilt(tmp_path: Path) -> None:
    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    out, _key, pub, signed = install_signed_manifest(policy_dir, tmp_path)
    verified = verify_startup_authorization_manifest(
        policy_dir,
        stored_manifest_path=out,
        public_key_path=pub,
        require_signature=True,
        require_key_registry=True,
    )
    assert verified["manifest_hash"] == signed["manifest_hash"]
    assert verified.get("verified_manifest_signature") is True
    assert verified.get("verified_policy_signing_key_status") == "active"


def test_startup_manifest_refuses_hash_mismatch(tmp_path: Path) -> None:
    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    out, _key, pub, _signed = install_signed_manifest(policy_dir, tmp_path)
    data = json.loads(out.read_text(encoding="utf-8"))
    data["manifest_hash"] = "sha256:" + ("00" * 32)
    out.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ScopeValidationError, match="hash mismatch"):
        verify_startup_authorization_manifest(
            policy_dir,
            stored_manifest_path=out,
            public_key_path=pub,
            require_signature=True,
            require_key_registry=True,
        )


def test_startup_manifest_refuses_bad_signature(tmp_path: Path) -> None:
    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    out, _key, pub, _signed = install_signed_manifest(policy_dir, tmp_path)
    other_key = tmp_path / "other.pem"
    other_pub = tmp_path / "other.pub"
    Ed25519Signer.generate_keypair(other_key, other_pub)
    with pytest.raises(ScopeValidationError, match="(signature|key id)"):
        verify_startup_authorization_manifest(
            policy_dir,
            stored_manifest_path=out,
            public_key_path=other_pub,
            require_signature=True,
            require_key_registry=True,
        )


def test_startup_manifest_refuses_revoked_policy_key(tmp_path: Path) -> None:
    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    out, _key, pub, _signed = install_signed_manifest(
        policy_dir, tmp_path, key_status="revoked"
    )
    with pytest.raises(ScopeValidationError, match="revoked"):
        verify_startup_authorization_manifest(
            policy_dir,
            stored_manifest_path=out,
            public_key_path=pub,
            require_signature=True,
            require_key_registry=True,
        )


@pytest.mark.enforce_manifest
def test_production_requires_signed_manifest(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    monkeypatch.delenv("SCOPE_ALLOW_UNSIGNED_AUTHORIZATION_MANIFEST", raising=False)
    monkeypatch.delenv("SCOPE_AUTHORIZATION_MANIFEST_PATH", raising=False)
    assert production_manifest_required() is True
    with pytest.raises(ScopeValidationError, match="required at startup"):
        ScopeEngine.from_policy_dir(POLICY)


def test_dev_allows_unsigned_without_manifest(monkeypatch) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    monkeypatch.delenv("SCOPE_REQUIRE_SIGNED_AUTHORIZATION_MANIFEST", raising=False)
    monkeypatch.delenv("SCOPE_ALLOW_UNSIGNED_AUTHORIZATION_MANIFEST", raising=False)
    assert production_manifest_required() is False
    engine = ScopeEngine.from_policy_dir(POLICY)
    assert engine.authorization_manifest is None


def test_engine_loads_signed_manifest_and_stamps_artifacts(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("SCOPE_PRODUCTION_MODE", raising=False)
    policy_dir = tmp_path / "policy"
    shutil.copytree(POLICY, policy_dir)
    out, _key, pub, signed = install_signed_manifest(policy_dir, tmp_path)
    engine = ScopeEngine.from_policy_dir(
        policy_dir,
        stored_manifest_path=out,
        manifest_public_key_path=pub,
        require_manifest_signature=True,
    )
    assert engine.authorization_manifest_hash == signed["manifest_hash"]
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "protocol_draft",
            "approved_authorization_envelope": envelope_for_scope(
                "protocol_draft", engine.policy
            ).to_dict(),
            "rationale": "ok",
        },
    )
    assert decision["authorization_manifest_hash"] == signed["manifest_hash"]
    assert decision["provenance"]["authorization_manifest_hash"] == signed["manifest_hash"]
    assert decision["authorization_manifest_signing_key_id"] == signed[
        "manifest_signature_key_id"
    ]
    grant = engine.issue_grant(packet, decision)
    assert grant["authorization_manifest_hash"] == signed["manifest_hash"]
    assert grant["provenance"]["authorization_manifest_hash"] == signed["manifest_hash"]
    assert grant["provenance"]["authorization_manifest_signing_key_id"] == signed[
        "manifest_signature_key_id"
    ]


def test_production_rejects_unsigned_escape_hatch(monkeypatch) -> None:
    """SCOPE_ALLOW_UNSIGNED_AUTHORIZATION_MANIFEST must not bypass production mode."""
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    monkeypatch.setenv("SCOPE_ALLOW_UNSIGNED_AUTHORIZATION_MANIFEST", "true")
    assert production_manifest_required() is True
    with pytest.raises(ScopeValidationError, match="required at startup"):
        ScopeEngine.from_policy_dir(POLICY)
