"""Tests for institutional env catalog, clone URL aliases, and key helper."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from scope.institutional_env import (
    INSTITUTIONAL_ENV_CATALOG,
    SIBLING_CLONE_URL_ENVS,
    SIBLING_PATH_ENVS,
    assert_live_contract_paths_or_raise,
    catalog_by_name,
    github_org_vars_checklist,
    missing_sibling_paths,
    production_env_checklist,
    resolve_sibling_clone_url,
)
from scope.rest_auth import production_rest_ready
from scope.signing import Ed25519PublicVerifier

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"
ENV_EXAMPLE = ROOT / "docs" / "env.institutional.example"


def test_env_example_lists_production_and_sibling_names() -> None:
    text = ENV_EXAMPLE.read_text(encoding="utf-8")
    required_snippets = (
        "SCOPE_OIDC_JWKS_URL",
        "SCOPE_OIDC_PUBLIC_KEY_PEM",
        "SCOPE_OIDC_ISSUER",
        "SCOPE_OIDC_AUDIENCE",
        "SCOPE_ISSUER_SIGNING_KEY",
        "SCOPE_ISSUER_PUBLIC_KEY",
        "SCOPE_AUTHORIZATION_MANIFEST_PATH",
        "SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY",
        "SCOPE_LEDGER_DATABASE_URL",
        "PF_CORE_REPO_PATH",
        "PCS_CORE_REPO_PATH",
        "AKTA_REPO_PATH",
        "PF_CORE_REPO",
        "PF_CORE_REPO_CLONE_URL",
        "SCOPE_REQUIRE_LIVE_CONTRACTS",
    )
    for name in required_snippets:
        assert name in text, f"docs/env.institutional.example missing {name}"


def test_catalog_covers_production_rest_env_names() -> None:
    by_name = catalog_by_name()
    for name in (
        "SCOPE_OIDC_JWKS_URL",
        "SCOPE_OIDC_PUBLIC_KEY_PEM",
        "SCOPE_TENANT_POLICY_MAP",
        "SCOPE_POLICY_DIR",
        "SCOPE_ARTIFACT_STORE_ROOT",
        "SCOPE_LEDGER_DATABASE_URL",
        "SCOPE_ISSUER_SIGNING_KEY",
        "SCOPE_ISSUER_PUBLIC_KEY",
        "SCOPE_AUTHORIZATION_MANIFEST_PATH",
        "SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY",
    ):
        assert name in by_name
    assert len(INSTITUTIONAL_ENV_CATALOG) >= 20
    assert set(SIBLING_PATH_ENVS) == {
        "PF_CORE_REPO_PATH",
        "PCS_CORE_REPO_PATH",
        "AKTA_REPO_PATH",
    }


def test_resolve_sibling_clone_url_prefers_canonical_then_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for names in SIBLING_CLONE_URL_ENVS.values():
        for name in names:
            monkeypatch.delenv(name, raising=False)
    assert resolve_sibling_clone_url("pf_core") is None
    monkeypatch.setenv("PF_CORE_REPO_CLONE_URL", "https://example/pf-alias.git")
    assert resolve_sibling_clone_url("pf_core") == "https://example/pf-alias.git"
    monkeypatch.setenv("PF_CORE_REPO", "https://example/pf-canonical.git")
    assert resolve_sibling_clone_url("pf_core") == "https://example/pf-canonical.git"


def test_assert_live_contract_paths_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SCOPE_REQUIRE_LIVE_CONTRACTS", raising=False)
    for name in SIBLING_PATH_ENVS:
        monkeypatch.delenv(name, raising=False)
    assert_live_contract_paths_or_raise()  # no-op when not required

    monkeypatch.setenv("SCOPE_REQUIRE_LIVE_CONTRACTS", "true")
    with pytest.raises(RuntimeError, match="PF_CORE_REPO_PATH"):
        assert_live_contract_paths_or_raise()
    assert set(missing_sibling_paths()) == set(SIBLING_PATH_ENVS)


def test_assert_live_contract_paths_ok_when_dirs_exist(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SCOPE_REQUIRE_LIVE_CONTRACTS", "true")
    for name in SIBLING_PATH_ENVS:
        sibling = tmp_path / name.lower()
        sibling.mkdir()
        monkeypatch.setenv(name, str(sibling))
    assert_live_contract_paths_or_raise()
    assert missing_sibling_paths() == []


def test_production_env_checklist_parses_jwks_and_keys_without_live_idp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in (
        "SCOPE_OIDC_JWKS_URL",
        "SCOPE_OIDC_PUBLIC_KEY_PEM",
        "SCOPE_TENANT_POLICY_MAP",
        "SCOPE_TENANT_AUTH_MAP",
        "SCOPE_LEDGER_DATABASE_URL",
        "SCOPE_POSTGRES_URL",
        "SCOPE_POLICY_DIR",
        "SCOPE_ARTIFACT_STORE_ROOT",
        "SCOPE_ISSUER_SIGNING_KEY",
        "SCOPE_ISSUER_PUBLIC_KEY",
        "SCOPE_AUTHORIZATION_MANIFEST_PATH",
        "SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY",
        "SCOPE_ALLOW_SQLITE_LEDGER_IN_PRODUCTION",
        "SCOPE_LEDGER_BACKEND",
    ):
        monkeypatch.delenv(key, raising=False)

    report = production_env_checklist()
    assert report["production_rest_ready"] is False
    assert "trusted_idp" in report["missing_requirements"]

    monkeypatch.setenv("SCOPE_OIDC_JWKS_URL", "https://idp.example/.well-known/jwks.json")
    monkeypatch.setenv("SCOPE_OIDC_ISSUER", "https://idp.example/")
    monkeypatch.setenv("SCOPE_OIDC_AUDIENCE", "scope-api")
    monkeypatch.setenv("SCOPE_TENANT_POLICY_MAP", '{"default":{"policy_dir":"policy"}}')
    monkeypatch.setenv("SCOPE_LEDGER_DATABASE_URL", "postgresql://scope:scope@localhost/scope")
    monkeypatch.setenv("SCOPE_POLICY_DIR", str(POLICY))
    monkeypatch.setenv("SCOPE_ARTIFACT_STORE_ROOT", "/var/scope/artifacts")
    monkeypatch.setenv("SCOPE_ISSUER_PUBLIC_KEY", "/keys/issuer.pub")
    monkeypatch.setenv("SCOPE_AUTHORIZATION_MANIFEST_PATH", "/manifest.json")
    monkeypatch.setenv("SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY", "/manifest.pub")

    ready, missing = production_rest_ready()
    assert ready is True, missing
    report = production_env_checklist()
    assert report["production_rest_ready"] is True
    assert report["env_present"]["SCOPE_OIDC_JWKS_URL"] is True
    assert report["env_present"]["SCOPE_ISSUER_PUBLIC_KEY"] is True
    assert report["env_present"]["SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY"] is True


def test_github_org_vars_checklist_documents_clone_aliases() -> None:
    rows = {row["name"]: row for row in github_org_vars_checklist()}
    assert "PF_CORE_REPO" in rows
    assert "PF_CORE_REPO_CLONE_URL" in rows["PF_CORE_REPO"]["also"]
    assert "SCOPE_REQUIRE_LIVE_CONTRACTS" in rows


def test_generate_dev_institutional_keys_script(tmp_path: Path) -> None:
    out = tmp_path / "dev-keys"
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "generate_dev_institutional_keys.py"),
            "--out-dir",
            str(out),
            "--exports",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert completed.returncode == 0, completed.stderr
    assert "DEV-ONLY" in completed.stderr
    assert (out / "issuer_ed25519.pem").is_file()
    assert (out / "issuer_ed25519.pub").is_file()
    assert (out / "manifest_signer_ed25519.pem").is_file()
    assert (out / "manifest_signer_ed25519.pub").is_file()
    assert "SCOPE_ISSUER_SIGNING_KEY" in completed.stdout
    assert "SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY" in completed.stdout
    # Public keys must be loadable verifiers (no network / IdP).
    Ed25519PublicVerifier(out / "issuer_ed25519.pub")
    Ed25519PublicVerifier(out / "manifest_signer_ed25519.pub")


def test_validate_institutional_env_script_exits_clean() -> None:
    completed = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "validate_institutional_env.py"), "--json"],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
        env={**os.environ, "SCOPE_REQUIRE_LIVE_CONTRACTS": ""},
    )
    assert completed.returncode == 0, completed.stderr
    assert "production_rest_ready" in completed.stdout


def test_clone_sibling_script_fails_without_urls() -> None:
    if sys.platform == "win32":
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(ROOT / "scripts" / "clone_sibling_contracts.ps1"),
            ],
            capture_output=True,
            text=True,
            check=False,
            cwd=ROOT,
            env={
                **os.environ,
                "PF_CORE_REPO": "",
                "PCS_CORE_REPO": "",
                "AKTA_REPO": "",
                "PF_CORE_REPO_CLONE_URL": "",
                "PCS_CORE_REPO_CLONE_URL": "",
                "AKTA_REPO_CLONE_URL": "",
                "DEFAULT_PF_CORE_REPO_CLONE_URL": "",
                "DEFAULT_PCS_CORE_REPO_CLONE_URL": "",
                "DEFAULT_AKTA_REPO_CLONE_URL": "",
            },
        )
        assert completed.returncode != 0
    else:
        completed = subprocess.run(
            ["bash", str(ROOT / "scripts" / "clone_sibling_contracts.sh")],
            capture_output=True,
            text=True,
            check=False,
            cwd=ROOT,
            env={
                "PATH": os.environ.get("PATH", ""),
                "HOME": os.environ.get("HOME", ""),
                "SIBLINGS_ROOT": str(ROOT / ".scope" / "test-siblings-empty"),
            },
        )
        assert completed.returncode != 0
        assert "No sibling clone URLs" in completed.stderr
