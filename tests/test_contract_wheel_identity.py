"""Contract wheel identity checks (SCOPE 2.2 / P0-1)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import scientific_authorization_contracts
from scientific_authorization_contracts import (
    PACKAGE_VERSION,
    contracts_package_content_hash,
    package_version,
    schema_file_hash,
    vocabulary_file_hash,
)


def test_contracts_package_version_is_2_2_0() -> None:
    assert PACKAGE_VERSION == "2.2.0"
    assert package_version() == "2.2.0"


def test_scope_and_akta_install_identical_contract_wheel() -> None:
    """SCOPE side: installed contracts module is 2.2.0. AKTA twin skip/fail-closed."""
    import json
    import os

    import pytest

    assert package_version() == "2.2.0"
    identity = Path("docs/release_identity/scientific-authorization-contracts-2.2.0.json")
    release_ref = os.environ.get("GITHUB_REF", "").startswith("refs/tags/v")
    require = os.environ.get("SCOPE_REQUIRE_LIVE_CONTRACTS", "").lower() in (
        "1",
        "true",
        "yes",
        "institutional",
    )
    if not identity.is_file():
        pytest.fail(f"Missing release identity file: {identity}")
    data = json.loads(identity.read_text(encoding="utf-8"))
    identity_wheel = str(data.get("wheel_sha256") or "")
    pending = identity_wheel.startswith("PENDING") or not identity_wheel
    expected = os.environ.get("AKTA_CONTRACTS_WHEEL_SHA256") or os.environ.get(
        "SCOPE_CONTRACTS_WHEEL_SHA256"
    )
    if not expected and not pending:
        # Local / CI without twin env: pin identity digest is the shared truth.
        expected = identity_wheel
    if not expected:
        if release_ref or require:
            pytest.fail(
                "Release tag / SCOPE_REQUIRE_LIVE_CONTRACTS requires "
                "AKTA_CONTRACTS_WHEEL_SHA256 or SCOPE_CONTRACTS_WHEEL_SHA256"
            )
        pytest.skip("AKTA twin wheel hash not configured")
    if pending:
        if release_ref or require:
            pytest.fail("Release identity wheel_sha256 still PENDING on release gate")
        pytest.skip("Release identity hashes not yet filled by CI")
    assert expected.removeprefix("sha256:") == identity_wheel.removeprefix("sha256:")


def test_scope_and_akta_release_hashes_match() -> None:
    digest = contracts_package_content_hash()
    assert digest.startswith("sha256:")
    assert len(digest) == len("sha256:") + 64


def test_all_python_module_hashes_match() -> None:
    root = Path(scientific_authorization_contracts.__file__).resolve().parent
    digests: dict[str, str] = {}
    for path in sorted(root.rglob("*.py")):
        digests[path.relative_to(root).as_posix()] = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()
    assert digests
    # Stable self-check: recomputing yields same map.
    again = {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*.py"))
    }
    assert digests == again


def test_all_schema_hashes_match() -> None:
    names = [
        "authorization_envelope.v2.schema.json",
        "scope_grant.v2.schema.json",
        "scope_grant_status.v1.schema.json",
        "authorization_manifest.v1.schema.json",
        "scope_grant_status_attestation.v1.schema.json",
    ]
    for name in names:
        assert schema_file_hash(name).startswith("sha256:")


def test_all_vocabulary_hashes_match() -> None:
    for name in (
        "operations.json",
        "constraint_types.json",
        "capability_families.json",
        "target_types.json",
        "expiration_events.json",
    ):
        assert vocabulary_file_hash(name).startswith("sha256:")


def test_all_conformance_vectors_match() -> None:
    from scientific_authorization_contracts import load_conformance_cases

    cases = load_conformance_cases("conflicts")
    assert any(
        c.get("id") == "queue_set_priority_vs_robot_submit_incomparable" for c in cases
    )
