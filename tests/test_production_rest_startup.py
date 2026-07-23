"""Production REST / engine startup fail-closed gates (institutional wiring)."""

from __future__ import annotations

from pathlib import Path

import pytest

from scope import ScopeEngine
from scope.config import ledger_database_url, live_postgres_required
from scope.errors import ScopeValidationError
from scope.rest_auth import PRODUCTION_REST_REQUIREMENTS, production_rest_ready
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger
from tests.manifest_helpers import install_signed_manifest

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"


def _clear_production_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "SCOPE_OIDC_JWKS_URL",
        "SCOPE_OIDC_PUBLIC_KEY_PEM",
        "SCOPE_REST_SERVICE_IDENTITY",
        "SCOPE_TENANT_POLICY_MAP",
        "SCOPE_TENANT_AUTH_MAP",
        "SCOPE_LEDGER_PATH",
        "SCOPE_LEDGER_SQLITE_PATH",
        "SCOPE_LEDGER_BACKEND",
        "SCOPE_LEDGER_DATABASE_URL",
        "SCOPE_POSTGRES_URL",
        "SCOPE_ALLOW_SQLITE_LEDGER_IN_PRODUCTION",
        "SCOPE_POLICY_DIR",
        "SCOPE_POLICY_BUNDLE_ROOT",
        "SCOPE_ARTIFACT_STORE_ROOT",
        "SCOPE_SIGNING_KEY",
        "SCOPE_ISSUER_SIGNING_KEY",
        "SCOPE_ISSUER_PUBLIC_KEY",
        "SCOPE_ISSUER_VERIFY_KEY",
        "SCOPE_KMS_ENDPOINT",
        "SCOPE_AUTHORIZATION_MANIFEST_PATH",
        "SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY",
    ):
        monkeypatch.delenv(key, raising=False)


def test_production_rest_ready_reports_known_requirements() -> None:
    assert "trusted_idp" in PRODUCTION_REST_REQUIREMENTS
    assert "signed_authorization_manifest" in PRODUCTION_REST_REQUIREMENTS
    assert "persistent_transactional_ledger" in PRODUCTION_REST_REQUIREMENTS


def test_production_rest_refuses_missing_idp(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_production_env(monkeypatch)
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    ready, missing = production_rest_ready()
    assert ready is False
    assert "trusted_idp" in missing


def test_service_identity_name_alone_is_not_trusted_idp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_production_env(monkeypatch)
    monkeypatch.setenv("SCOPE_REST_SERVICE_IDENTITY", "scope-service")
    ready, missing = production_rest_ready()
    assert ready is False
    assert "trusted_idp" in missing


def test_production_rest_refuses_missing_manifest(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_production_env(monkeypatch)
    monkeypatch.setenv("SCOPE_OIDC_JWKS_URL", "https://idp.example/.well-known/jwks.json")
    monkeypatch.setenv("SCOPE_TENANT_POLICY_MAP", '{"lab-a":{"policy_dir":"policy"}}')
    monkeypatch.setenv("SCOPE_LEDGER_DATABASE_URL", "postgresql://scope:scope@localhost/scope")
    monkeypatch.setenv("SCOPE_POLICY_DIR", str(POLICY))
    monkeypatch.setenv("SCOPE_ARTIFACT_STORE_ROOT", "/var/scope/artifacts")
    monkeypatch.setenv("SCOPE_ISSUER_PUBLIC_KEY", "/keys/issuer.pub")
    ready, missing = production_rest_ready()
    assert ready is False
    assert "signed_authorization_manifest" in missing


def test_production_rest_refuses_missing_ledger(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_production_env(monkeypatch)
    monkeypatch.setenv("SCOPE_OIDC_PUBLIC_KEY_PEM", "-----BEGIN PUBLIC KEY-----\nMII\n")
    monkeypatch.setenv("SCOPE_TENANT_POLICY_MAP", "{}")
    monkeypatch.setenv("SCOPE_POLICY_DIR", str(POLICY))
    monkeypatch.setenv("SCOPE_ARTIFACT_STORE_ROOT", "/tmp/artifacts")
    monkeypatch.setenv("SCOPE_ISSUER_SIGNING_KEY", "/keys/issuer.pem")
    monkeypatch.setenv("SCOPE_AUTHORIZATION_MANIFEST_PATH", "/manifest.json")
    monkeypatch.setenv("SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY", "/manifest.pub")
    # SQLite path without explicit production escape hatch is not enough.
    monkeypatch.setenv("SCOPE_LEDGER_BACKEND", "sqlite")
    monkeypatch.setenv("SCOPE_LEDGER_SQLITE_PATH", "/tmp/ledger.sqlite")
    ready, missing = production_rest_ready()
    assert ready is False
    assert "persistent_transactional_ledger" in missing


def test_production_rest_accepts_postgres_and_oidc(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_production_env(monkeypatch)
    monkeypatch.setenv("SCOPE_OIDC_JWKS_URL", "https://idp.example/jwks")
    monkeypatch.setenv("SCOPE_TENANT_POLICY_MAP", '{"default":{"policy_dir":"policy"}}')
    monkeypatch.setenv("SCOPE_POSTGRES_URL", "postgresql://scope:scope@db/scope")
    monkeypatch.setenv("SCOPE_POLICY_DIR", str(POLICY))
    monkeypatch.setenv("SCOPE_ARTIFACT_STORE_ROOT", "/var/scope/artifacts")
    monkeypatch.setenv("SCOPE_ISSUER_PUBLIC_KEY", "/keys/issuer.pub")
    monkeypatch.setenv("SCOPE_AUTHORIZATION_MANIFEST_PATH", "/manifest.json")
    monkeypatch.setenv("SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY", "/manifest.pub")
    ready, missing = production_rest_ready()
    assert ready is True, missing
    assert missing == []
    assert ledger_database_url() == "postgresql://scope:scope@db/scope"


def test_production_rest_allows_sqlite_with_explicit_escape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_production_env(monkeypatch)
    monkeypatch.setenv("SCOPE_OIDC_JWKS_URL", "https://idp.example/jwks")
    monkeypatch.setenv("SCOPE_TENANT_POLICY_MAP", "{}")
    monkeypatch.setenv("SCOPE_ALLOW_SQLITE_LEDGER_IN_PRODUCTION", "1")
    monkeypatch.setenv("SCOPE_LEDGER_BACKEND", "sqlite")
    monkeypatch.setenv("SCOPE_LEDGER_SQLITE_PATH", "/tmp/ledger.sqlite")
    monkeypatch.setenv("SCOPE_POLICY_DIR", str(POLICY))
    monkeypatch.setenv("SCOPE_ARTIFACT_STORE_ROOT", "/tmp/artifacts")
    monkeypatch.setenv("SCOPE_ISSUER_SIGNING_KEY", "/keys/issuer.pem")
    monkeypatch.setenv("SCOPE_AUTHORIZATION_MANIFEST_PATH", "/manifest.json")
    monkeypatch.setenv("SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY", "/manifest.pub")
    ready, missing = production_rest_ready()
    assert ready is True, missing


def test_production_engine_refuses_sqlite_without_escape(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    monkeypatch.delenv("SCOPE_ALLOW_SQLITE_LEDGER_IN_PRODUCTION", raising=False)
    monkeypatch.delenv("SCOPE_ISSUER_SIGNING_KEY", raising=False)
    monkeypatch.delenv("SCOPE_ISSUER_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("SCOPE_SIGNING_KEY", raising=False)
    policy_dir = tmp_path / "policy"
    import shutil

    shutil.copytree(POLICY, policy_dir)
    out, _key, pub, _signed = install_signed_manifest(policy_dir, tmp_path)
    issuer = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer, issuer_pub)
    monkeypatch.setenv("SCOPE_ISSUER_PUBLIC_KEY", str(issuer_pub))
    with pytest.raises(ScopeValidationError, match="PostgresScopeLedger required"):
        ScopeEngine.from_policy_dir(
            policy_dir,
            ledger=SqliteScopeLedger(tmp_path / "led.sqlite"),
            stored_manifest_path=out,
            manifest_public_key_path=pub,
            require_manifest_signature=True,
            require_production_deps=True,
        )


def test_production_engine_loads_issuer_verifier_from_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    monkeypatch.setenv("SCOPE_ALLOW_SQLITE_LEDGER_IN_PRODUCTION", "1")
    monkeypatch.delenv("SCOPE_LEDGER_DATABASE_URL", raising=False)
    monkeypatch.delenv("SCOPE_POSTGRES_URL", raising=False)
    policy_dir = tmp_path / "policy"
    import shutil

    shutil.copytree(POLICY, policy_dir)
    out, _key, pub, _signed = install_signed_manifest(policy_dir, tmp_path)
    issuer = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer, issuer_pub)
    monkeypatch.setenv("SCOPE_ISSUER_PUBLIC_KEY", str(issuer_pub))
    engine = ScopeEngine.from_policy_dir(
        policy_dir,
        ledger=SqliteScopeLedger(tmp_path / "led.sqlite"),
        stored_manifest_path=out,
        manifest_public_key_path=pub,
        require_manifest_signature=True,
        require_production_deps=True,
    )
    assert engine._issuer_verifier is not None
    assert engine.authorization_manifest_hash


def test_live_postgres_required_from_ci_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SCOPE_REQUIRE_LIVE_POSTGRES", raising=False)
    monkeypatch.setenv("SCOPE_CI_PROFILE", "institutional")
    assert live_postgres_required() is True
    monkeypatch.setenv("SCOPE_CI_PROFILE", "local")
    assert live_postgres_required() is False
