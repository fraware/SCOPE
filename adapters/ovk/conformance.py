"""OVK conformance hooks (SCOPE-AS-05).

OVK remains out-of-repo for this release. PF-Core is the in-repo
machine-checked obligation / predicate layer. This adapter exposes
conformance hooks and local fakes only — no live OVK dependency in CI.
"""

from __future__ import annotations

from typing import Any, Mapping, Protocol

from scope.errors import GrantValidationError
from scope.hash import compute_hash

OVK_ADAPTER_VERSION = "scope-ovk-conformance-v1"


class ObligationChecker(Protocol):
    """Minimal checker protocol for offline conformance tests."""

    def check_obligation(self, obligation: Mapping[str, Any]) -> dict[str, Any]:
        ...


class LocalFakeOVKChecker:
    """Deterministic local fake used in contract tests (not a live OVK client)."""

    def __init__(self, *, accept: bool = True) -> None:
        self.accept = accept
        self.calls: list[dict[str, Any]] = []

    def check_obligation(self, obligation: Mapping[str, Any]) -> dict[str, Any]:
        payload = dict(obligation)
        self.calls.append(payload)
        digest = compute_hash(payload)
        if not self.accept:
            return {
                "checker": "local_fake_ovk",
                "adapter_version": OVK_ADAPTER_VERSION,
                "accepted": False,
                "obligation_hash": digest,
                "reason": "local fake configured to reject",
            }
        return {
            "checker": "local_fake_ovk",
            "adapter_version": OVK_ADAPTER_VERSION,
            "accepted": True,
            "obligation_hash": digest,
            "reason": None,
        }


def invoke_conformance_hook(
    obligation: Mapping[str, Any],
    *,
    checker: ObligationChecker | None = None,
    require_accepted: bool = True,
) -> dict[str, Any]:
    """
    Run a conformance hook against a PF-shaped obligation.

    Default checker is ``LocalFakeOVKChecker``. Live OVK is intentionally
    unsupported in-repo for this release (see ADR-0007).
    """
    active = checker if checker is not None else LocalFakeOVKChecker()
    result = active.check_obligation(obligation)
    if require_accepted and not result.get("accepted"):
        raise GrantValidationError(
            f"OVK conformance hook rejected obligation: {result.get('reason')}"
        )
    return result


__all__ = [
    "OVK_ADAPTER_VERSION",
    "LocalFakeOVKChecker",
    "ObligationChecker",
    "invoke_conformance_hook",
]
