"""SCOPE↔AKTA wheel interop gate (SCOPE 2.2 / P0-11).

Skips when AKTA is absent or lacks documented ``akta.scope_interop`` entrypoints,
unless a release-tag / ``SCOPE_REQUIRE_LIVE_CONTRACTS`` / ``SCOPE_REQUIRE_AKTA_INTEROP``
gate is active — then fail closed.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "scripts" / "run_akta_interop_conformance.py"

REQUIRED_ENTRYPOINTS = (
    "strict_verify_grant",
    "verify_action_containment",
    "verify_status_attestation",
    "verify_evidence_independence",
    "reject_exhausted_use",
)


def _akta_strict_apis_ready() -> bool:
    if importlib.util.find_spec("akta.scope_interop") is None:
        return False
    try:
        mod = importlib.import_module("akta.scope_interop")
    except ImportError:
        return False
    return all(callable(getattr(mod, name, None)) for name in REQUIRED_ENTRYPOINTS)


def _release_tag_required() -> bool:
    ref = os.environ.get("GITHUB_REF", "")
    if ref.startswith("refs/tags/"):
        return True
    if os.environ.get("SCOPE_RELEASE_TAG", "").lower() in ("1", "true", "yes"):
        return True
    if os.environ.get("SCOPE_REQUIRE_AKTA_INTEROP", "").lower() in (
        "1",
        "true",
        "yes",
        "release",
    ):
        return True
    return os.environ.get("SCOPE_REQUIRE_LIVE_CONTRACTS", "").lower() in (
        "1",
        "true",
        "yes",
        "institutional",
    )


def test_akta_interop_runner_fails_closed_without_strict_apis() -> None:
    """Runner must not treat bare AKTA presence as success."""
    if _akta_strict_apis_ready():
        pytest.skip("AKTA strict APIs present; covered by conformance test")
    result = subprocess.run(
        [sys.executable, str(RUNNER)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    detail = (result.stdout or "") + (result.stderr or "")
    assert "FAIL" in detail
    assert "presence" not in detail.lower() or "not a pass" in detail.lower()


def test_akta_wheel_interop_conformance() -> None:
    if not RUNNER.is_file():
        pytest.fail(f"Missing interop runner: {RUNNER}")

    ready = _akta_strict_apis_ready()
    mandatory = _release_tag_required()

    if not ready and not mandatory:
        pytest.skip(
            "akta.scope_interop strict verify APIs not installed "
            "(optional off release tags)"
        )

    env = os.environ.copy()
    # Ensure sibling checkouts remain importable in the runner subprocess.
    path_parts = [str(ROOT), str(ROOT / "scientific-authorization-contracts" / "src")]
    akta_repo = os.environ.get("AKTA_REPO_PATH", "").strip()
    if akta_repo:
        path_parts.append(akta_repo)
    else:
        sibling = ROOT.parent / "AKTA"
        if sibling.is_dir():
            path_parts.append(str(sibling))
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join(path_parts + ([existing] if existing else []))

    result = subprocess.run(
        [sys.executable, str(RUNNER)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stdout or "") + "\n" + (result.stderr or "")
        pytest.fail(
            "AKTA wheel interop failed"
            + (" (mandatory release gate)" if mandatory else "")
            + f" (exit {result.returncode}):\n{detail}"
        )
