"""P1-15: service identities require signed delegation; env flags alone insufficient."""

from __future__ import annotations

from pathlib import Path

import pytest

from scope.errors import ScopeValidationError
from scope.hash import attach_hash
from scope.institutional_identity import (
    DirectoryIdentityResolver,
    verify_signed_service_delegation,
)
from scope.rest_auth import AuthenticatedPrincipal, bind_reviewer_to_principal
from scope.signing import Ed25519Signer


def _principal() -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        caller_id="scope-service",
        tenant_id="lab-a",
        roles=["service"],
        identity_source="service_identity",
    )


def _signed_delegation(tmp_path: Path, *, reviewer_id: str = "bob") -> dict:
    key = tmp_path / "deleg.pem"
    pub = tmp_path / "deleg.pub"
    Ed25519Signer.generate_keypair(key, pub)
    signer = Ed25519Signer(key)
    body = {
        "delegation_id": "dlg-1",
        "service_id": "scope-service",
        "reviewer_id": reviewer_id,
        "status": "active",
        "public_key_path": str(pub),
    }
    hashed = attach_hash(body, "delegation_hash")
    hashed["signed_payload_hash"] = hashed["delegation_hash"]
    hashed["delegation_signature"] = signer.sign(hashed, "delegation_hash")
    hashed["signature_algorithm"] = "Ed25519"
    return hashed


def test_env_flag_alone_cannot_substitute_reviewer(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SCOPE_ALLOW_SERVICE_REVIEWER_SUBSTITUTION", "true")
    with pytest.raises(ScopeValidationError, match="signed|delegation"):
        bind_reviewer_to_principal(
            {"reviewer_id": "bob", "role": "protocol_owner"},
            _principal(),
            allow_service_delegation=True,
        )


def test_signed_delegation_allows_service_substitution(tmp_path: Path) -> None:
    delegation = _signed_delegation(tmp_path)
    bound = bind_reviewer_to_principal(
        {
            "reviewer_id": "bob",
            "role": "protocol_owner",
            "service_delegation": delegation,
        },
        _principal(),
    )
    assert bound["reviewer_id"] == "bob"
    assert bound.get("service_delegation_verified")


def test_verify_signed_service_delegation_rejects_wrong_service(tmp_path: Path) -> None:
    delegation = _signed_delegation(tmp_path)
    with pytest.raises(ScopeValidationError, match="service_id"):
        verify_signed_service_delegation(
            delegation, service_id="other-service", reviewer_id="bob"
        )


def test_production_requires_directory_membership(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    policy = tmp_path / "policy"
    policy.mkdir()
    (policy / "org_rbac.yaml").write_text(
        "version: scope-core-v1.0\norg_units: {}\ndelegations: []\n",
        encoding="utf-8",
    )
    resolver = DirectoryIdentityResolver(policy, default_tenant_id="lab-a")
    with pytest.raises(ScopeValidationError, match="organizational-directory"):
        resolver.resolve(reviewer_id="unknown-reviewer", claimed_role="protocol_owner")
