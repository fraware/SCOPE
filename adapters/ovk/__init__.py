"""OVK adapter surface (conformance hooks only; no live OVK in CI)."""

from adapters.ovk.conformance import (
    OVK_ADAPTER_VERSION,
    LocalFakeOVKChecker,
    ObligationChecker,
    invoke_conformance_hook,
)

__all__ = [
    "OVK_ADAPTER_VERSION",
    "LocalFakeOVKChecker",
    "ObligationChecker",
    "invoke_conformance_hook",
]
