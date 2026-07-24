"""Fail-closed mandatory control evidence (SCOPE 2.2 / P0-9)."""

from __future__ import annotations

from scientific_authorization_contracts.constraints import evaluate_constraint_runtime


def test_requires_recording_fails_without_evidence() -> None:
    ok, reason = evaluate_constraint_runtime(
        {"requires_recording": True},
        {"requested_tool": "x"},
    )
    assert ok is False
    assert reason and "requires_recording" in reason


def test_requires_recording_fails_on_satisfied_default_removed() -> None:
    ok, _ = evaluate_constraint_runtime(
        {"requires_recording": True},
        {"satisfied": True},
    )
    assert ok is False


def test_requires_recording_passes_with_bound_artifact() -> None:
    ok, reason = evaluate_constraint_runtime(
        {"requires_recording": True},
        {
            "control_evidence": {
                "requires_recording": {
                    "satisfied": True,
                    "artifact_id": "rec-1",
                    "artifact_hash": "sha256:" + ("ab" * 32),
                }
            }
        },
    )
    assert ok is True, reason


def test_requires_pf_core_trace_accepts_trace_binding() -> None:
    ok, reason = evaluate_constraint_runtime(
        {"requires_pf_core_trace": True},
        {
            "control_evidence": {
                "requires_pf_core_trace": {
                    "satisfied": True,
                    "trace_id": "tr-1",
                    "trace_hash": "sha256:" + ("cd" * 32),
                }
            }
        },
    )
    assert ok is True, reason


def test_requires_release_manifest_registered() -> None:
    from scientific_authorization_contracts.loaders import constraint_types

    assert "requires_release_manifest" in constraint_types()
    ok, _ = evaluate_constraint_runtime({"requires_release_manifest": True}, {})
    assert ok is False
