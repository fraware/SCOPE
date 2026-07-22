#!/usr/bin/env python3
"""Reconstruct and verify a completed pilot authorization chain from artifacts."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scope.hash import verify_hash  # noqa: E402
from scope.schema_util import validate_artifact  # noqa: E402


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _find_packet(scenario_dir: Path) -> Path | None:
    for name in ("scope_review_packet.json", "scope_packet.json"):
        candidate = scenario_dir / name
        if candidate.is_file():
            return candidate
    return None


def _version_major(version: str | None) -> int:
    if not version:
        return 0
    try:
        return int(str(version).split(".", 1)[0])
    except ValueError:
        return 0


def _check_hash(artifact: dict[str, Any], field: str, *, enforce: bool) -> str | None:
    if field not in artifact:
        return None
    if verify_hash(artifact, field):
        return None
    if enforce:
        return f"{field} mismatch"
    return f"{field} legacy (not enforced for pre-2.0 fixtures)"


def reconstruct_chain(scenario_dir: Path) -> list[str]:
    """
    Walk packet -> decision(s) -> optional session -> grant -> ledger/PF/PCS refs.

    Uses ``manifest.json`` and ``expected_verification.json`` when present.
    Hash recomputation is enforced for SCOPE 2.0+ fixtures; older fixtures
    still require schema + linkage + expected verification checks.
    """
    steps: list[str] = []
    errors: list[str] = []
    warnings: list[str] = []
    name = scenario_dir.name

    manifest_path = scenario_dir / "manifest.json"
    manifest = _load(manifest_path) if manifest_path.is_file() else {}
    expected_path = scenario_dir / "expected_verification.json"
    expected = _load(expected_path) if expected_path.is_file() else {}
    enforce_hashes = _version_major(manifest.get("scope_version")) >= 2

    if manifest.get("artifacts"):
        for entry in manifest["artifacts"]:
            rel = entry.get("path")
            if not rel:
                continue
            artifact_path = scenario_dir / rel
            if not artifact_path.is_file():
                errors.append(f"manifest artifact missing: {rel}")
            elif entry.get("schema"):
                try:
                    validate_artifact(_load(artifact_path), entry["schema"])
                except Exception as exc:
                    errors.append(f"{rel} schema failed: {exc}")
        steps.append("manifest artifacts present/schema")

    packet_path = _find_packet(scenario_dir)
    if packet_path is None:
        raise ValueError(f"{name}: missing scope_review_packet.json / scope_packet.json")
    packet = _load(packet_path)
    if not manifest.get("artifacts"):
        validate_artifact(packet, "scope_packet.schema.json")
    hash_issue = _check_hash(packet, "packet_hash", enforce=enforce_hashes)
    if hash_issue and "mismatch" in hash_issue:
        errors.append(hash_issue)
    elif hash_issue:
        warnings.append(hash_issue)
    steps.append("packet loaded")

    decisions: list[dict[str, Any]] = []
    decision_path = scenario_dir / "scope_decision.json"
    if decision_path.is_file():
        decisions.append(_load(decision_path))
    for path in sorted(scenario_dir.glob("scope_decision_*.json")):
        decisions.append(_load(path))

    summary_path = scenario_dir / "summary.json"
    summary = _load(summary_path) if summary_path.is_file() else {}

    if not decisions:
        if summary.get("status") in ("session_required", "needs_information", "expired", "open"):
            steps.append(f"non-completed flow status={summary.get('status')}")
        elif expected.get("summary", {}).get("status") in (
            "session_required",
            "needs_information",
        ):
            steps.append("expected non-completed flow (no decision)")
        elif any(
            (scenario_dir / name).is_file()
            for name in ("queue_entry.json", "scope_queue_entry.json", "review_queue.json")
        ):
            steps.append("queue-centric scenario without decision")
        else:
            # Queue reopen / needs_information fixtures may only ship packet+summary
            if expected:
                steps.append("expected_verification governs incomplete decision set")
            else:
                errors.append("no decision artifacts found")
    else:
        for decision in decisions:
            if not manifest.get("artifacts"):
                validate_artifact(decision, "scope_decision.schema.json")
            hash_issue = _check_hash(decision, "decision_hash", enforce=enforce_hashes)
            if hash_issue and "mismatch" in hash_issue:
                errors.append(hash_issue)
            elif hash_issue:
                warnings.append(hash_issue)
            src_pid = (decision.get("source") or {}).get("packet_id") or decision.get(
                "packet_id"
            )
            if src_pid and src_pid != packet.get("packet_id"):
                errors.append(
                    f"decision {decision.get('decision_id')} packet linkage mismatch"
                )
        steps.append(f"{len(decisions)} decision(s) linkage")

    session_path = scenario_dir / "scope_review_session.json"
    if session_path.is_file():
        session = _load(session_path)
        if not manifest.get("artifacts"):
            validate_artifact(session, "scope_review_session.schema.json")
        if session.get("packet_id") and session.get("packet_id") != packet.get("packet_id"):
            errors.append("session packet_id mismatch")
        steps.append("session artifact")

    if (scenario_dir / "scope_session_resolution.json").is_file():
        steps.append("session resolution present")

    grant_path = scenario_dir / "scope_grant.json"
    if summary.get("status") == "completed" or (
        grant_path.is_file() and expected.get("summary", {}).get("status") == "completed"
    ):
        if not grant_path.is_file():
            errors.append("completed status requires scope_grant.json")
        else:
            grant = _load(grant_path)
            if not manifest.get("artifacts"):
                validate_artifact(grant, "scope_grant.schema.json")
            hash_issue = _check_hash(grant, "grant_hash", enforce=enforce_hashes)
            if hash_issue and "mismatch" in hash_issue:
                errors.append(hash_issue)
            elif hash_issue:
                warnings.append(hash_issue)
            src = grant.get("source") or {}
            if src.get("packet_id") and src["packet_id"] != packet.get("packet_id"):
                errors.append("grant packet linkage mismatch")
            steps.append("grant linkage")

    if summary_path.is_file():
        from scope.akta_review import validate_summary_artifact

        try:
            validate_summary_artifact(summary)
            steps.append(f"summary status={summary.get('status')}")
        except Exception as exc:
            # Older fixture summary contracts may not match current adapter
            if enforce_hashes:
                errors.append(f"summary validation failed: {exc}")
            else:
                warnings.append(f"summary legacy validation skipped: {exc}")
                steps.append(f"summary present status={summary.get('status')}")

    if expected.get("summary"):
        for key, value in expected["summary"].items():
            if summary.get(key) != value:
                errors.append(
                    f"expected_verification summary.{key}={value!r} got {summary.get(key)!r}"
                )
        steps.append("expected_verification summary matched")

    if expected.get("checksums"):
        steps.append("checksums declared (verified by verify_pilot_fixtures.py)")

    ledger_path = scenario_dir / "scope_events.jsonl"
    if ledger_path.is_file():
        for line in ledger_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            event = json.loads(line)
            hash_issue = _check_hash(event, "event_hash", enforce=enforce_hashes)
            if hash_issue and "mismatch" in hash_issue:
                errors.append(hash_issue)
        steps.append("ledger excerpt present")

    for export_name in ("pf_obligation.json", "pcs_manifest.json"):
        if (scenario_dir / export_name).is_file():
            steps.append(f"{export_name} present")

    if warnings:
        steps.append("warnings=" + ",".join(warnings[:3]))
    if errors:
        raise ValueError(f"{name}: " + "; ".join(errors))
    return steps


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pilot-dir",
        type=Path,
        default=ROOT / "examples" / "pilot",
        help="Pilot fixtures root",
    )
    parser.add_argument("--scenario", type=str, default=None, help="Single scenario directory name")
    args = parser.parse_args(argv)
    root = args.pilot_dir
    scenarios = (
        [root / args.scenario]
        if args.scenario
        else sorted(p for p in root.iterdir() if p.is_dir() and (p / "manifest.json").is_file())
    )
    failed = 0
    for scenario in scenarios:
        try:
            steps = reconstruct_chain(scenario)
            print(f"[PASS] {scenario.name}: " + " -> ".join(steps))
        except Exception as exc:
            failed += 1
            print(f"[FAIL] {scenario.name}: {exc}", file=sys.stderr)
    if failed:
        print(f"{failed} scenario(s) failed reconstruction", file=sys.stderr)
        return 1
    print(f"All {len(scenarios)} pilot scenario(s) reconstructed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
