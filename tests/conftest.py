"""Shared pytest fixtures for SCOPE unit tests."""

from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True)
def _allow_unsigned_manifest_for_unit_tests(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest):
    """
    Unit tests that toggle production mode typically do not provision a signed
    authorization manifest. Use an explicit non-institutional escape hatch
    unless the test opts into full manifest enforcement.
    """
    if request.node.get_closest_marker("enforce_manifest"):
        monkeypatch.delenv("SCOPE_ALLOW_UNSIGNED_AUTHORIZATION_MANIFEST", raising=False)
        return
    if os.environ.get("SCOPE_TEST_ENFORCE_MANIFEST", "").lower() in ("1", "true", "yes"):
        return
    monkeypatch.setenv("SCOPE_ALLOW_UNSIGNED_AUTHORIZATION_MANIFEST", "1")
