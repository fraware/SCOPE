"""Pilot chain reconstruction acceptance tests."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_reconstruct_pilot_chain_script() -> None:
    completed = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "reconstruct_pilot_chain.py")],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert "reconstructed" in completed.stdout.lower()


def test_reconstruct_single_scenario_api() -> None:
    from scripts.reconstruct_pilot_chain import reconstruct_chain

    pilot = ROOT / "examples" / "pilot"
    scenarios = [p for p in pilot.iterdir() if p.is_dir() and (p / "manifest.json").is_file()]
    assert scenarios
    for scenario in scenarios:
        steps = reconstruct_chain(scenario)
        assert steps
