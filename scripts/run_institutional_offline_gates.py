#!/usr/bin/env python3
"""Run SCOPE institutional offline gates (AS-01..AS-08) without live Postgres.

Prefer this over ``scripts/ci.sh --institutional`` when validating in-repo
acceptance. Live IdP / WORM / remote ledger / sibling PF-PCS-AKTA repos remain
external.

Usage:
  python scripts/run_institutional_offline_gates.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

AS_TESTS = [
    "tests/test_as01_packet_freeze.py",
    "tests/test_as02_reviewer_independence.py",
    "tests/test_as03_pilot_modes.py",
    "tests/test_as04_grant_hardening.py",
    "tests/test_as05_runtime_evidence.py",
    "tests/test_as06_outcome_feedback.py",
    "tests/test_as07_quality_metrics.py",
    "tests/test_as08_institutional_pilot_release.py",
]


def _run(cmd: list[str]) -> int:
    print("+", " ".join(cmd), flush=True)
    return subprocess.call(cmd, cwd=ROOT)


def main() -> int:
    missing = [p for p in AS_TESTS if not (ROOT / p).is_file()]
    if missing:
        print("Missing AS test files:", ", ".join(missing), file=sys.stderr)
        return 1

    # Fail closed on stale contracts wheel before AS suite (wrong-wheel skew).
    code = _run(
        [
            sys.executable,
            str(ROOT / "scripts" / "check_contracts_as_coherence.py"),
        ]
    )
    if code != 0:
        return code

    code = _run([sys.executable, "-m", "pytest", *AS_TESTS, "-q"])
    if code != 0:
        return code

    code = _run(
        [
            sys.executable,
            str(ROOT / "scripts" / "reconstruct_pilot_chain.py"),
            "--pilot-dir",
            str(ROOT / "examples" / "institutional_pilot_as"),
            "--institutional-stack",
        ]
    )
    if code != 0:
        return code

    # Also keep classic pilot pack green when present.
    classic = ROOT / "examples" / "pilot"
    if classic.is_dir():
        code = _run([sys.executable, str(ROOT / "scripts" / "verify_pilot_fixtures.py")])
        if code != 0:
            return code
        code = _run(
            [
                sys.executable,
                str(ROOT / "scripts" / "reconstruct_pilot_chain.py"),
                "--pilot-dir",
                str(classic),
            ]
        )
        if code != 0:
            return code

    print("Institutional offline gates PASSED (AS-01..AS-08 + reconstruction)")
    print(
        "External still required for production marketing: live IdP, WORM Object "
        "Lock, remote ledger, optional live sibling contracts."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
