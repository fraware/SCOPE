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
from scope.runtime_evidence import (  # noqa: E402
    EVENT_REVOCATION_STATUS_OBSERVED,
    EVENT_RUNTIME_BLOCKED,
    EVENT_RUNTIME_CONSUME,
    EVENT_RUNTIME_PREFLIGHT,
    GRANT_USE_EVENT_TYPES,
    assert_export_refs_consistent,
    is_grant_use_event,
    pf_trace_ref_from_obligation,
    pcs_release_ref_from_manifest,
    validate_claimed_export_refs,
)


def _ledger_events(scenario_dir: Path) -> list[dict[str, Any]]:
    ledger_path = scenario_dir / "scope_events.jsonl"
    if not ledger_path.is_file():
        return []
    events: list[dict[str, Any]] = []
    for line in ledger_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            events.append(json.loads(line))
    return events


def reconstruct_runtime_path(scenario_dir: Path) -> list[str]:
    """
    Rebuild preflight -> consume -> PF/PCS export path from fixture artifacts.

    Expects ledger events (scope_events.jsonl) and optional pf_obligation.json /
    release_manifest.json (or pcs_manifest.json). Fail closed when exports claim
    refs that are missing or chain-mismatched.
    """
    steps: list[str] = []
    errors: list[str] = []
    name = scenario_dir.name

    events = _ledger_events(scenario_dir)
    if not events:
        raise ValueError(f"{name}: runtime reconstruction requires scope_events.jsonl")

    preflights = [e for e in events if e.get("event_type") == EVENT_RUNTIME_PREFLIGHT]
    consumes = [e for e in events if is_grant_use_event(e)]
    blocked = [e for e in events if e.get("event_type") == EVENT_RUNTIME_BLOCKED]
    rev_obs = [
        e for e in events if e.get("event_type") == EVENT_REVOCATION_STATUS_OBSERVED
    ]
    if not preflights and not consumes and not blocked:
        raise ValueError(f"{name}: no runtime_preflight/consume/blocked events found")
    if preflights:
        steps.append(f"preflight x{len(preflights)}")
    if consumes:
        steps.append(f"consume x{len(consumes)}")
        for ev in consumes:
            meta = ev.get("metadata") or {}
            if meta.get("evidence_subtype") == EVENT_RUNTIME_CONSUME or ev.get(
                "event_type"
            ) == EVENT_RUNTIME_CONSUME:
                if not meta.get("idempotency_key") and not ev.get("idempotency_key"):
                    errors.append("runtime_consume missing idempotency_key")
                if "remaining_authority" not in meta:
                    errors.append("runtime_consume missing remaining_authority")
                if meta.get("disposition") not in ("allow", "block"):
                    errors.append("runtime_consume missing allow/block disposition")
    if blocked:
        steps.append(f"blocked x{len(blocked)}")
    if rev_obs:
        steps.append(f"revocation_status_observed x{len(rev_obs)}")

    # Chain id consistency across runtime events when present.
    chain_ids = {
        e.get("action_chain_id") or (e.get("metadata") or {}).get("action_chain_id")
        for e in events
        if e.get("event_type")
        in {
            EVENT_RUNTIME_PREFLIGHT,
            EVENT_RUNTIME_CONSUME,
            EVENT_RUNTIME_BLOCKED,
            EVENT_REVOCATION_STATUS_OBSERVED,
            *GRANT_USE_EVENT_TYPES,
        }
        and (e.get("action_chain_id") or (e.get("metadata") or {}).get("action_chain_id"))
    }
    if len(chain_ids) > 1:
        errors.append(f"action_chain_id mismatch across runtime events: {sorted(chain_ids)}")
    chain_id = next(iter(chain_ids), None)

    pf_path = scenario_dir / "pf_obligation.json"
    pcs_path = scenario_dir / "release_manifest.json"
    if not pcs_path.is_file():
        pcs_path = scenario_dir / "pcs_manifest.json"
    obligation = _load(pf_path) if pf_path.is_file() else None
    manifest = _load(pcs_path) if pcs_path.is_file() else None
    export_claimed = obligation is not None or manifest is not None
    if export_claimed:
        try:
            pf_ref = pf_trace_ref_from_obligation(obligation) if obligation else None
            pcs_ref = pcs_release_ref_from_manifest(manifest) if manifest else None
            validate_claimed_export_refs(
                export_claimed=True,
                pf_trace_ref=pf_ref,
                pcs_release_ref=pcs_ref,
                require_pf=obligation is not None,
                require_pcs=manifest is not None,
            )
            assert_export_refs_consistent(
                action_chain_id=chain_id,
                obligation=obligation,
                manifest=manifest,
            )
            steps.append("pf/pcs export refs consistent")
        except Exception as exc:
            errors.append(f"export ref check failed: {exc}")

    if errors:
        raise ValueError(f"{name}: " + "; ".join(errors))
    return steps


def reconstruct_institutional_stack(scenario_dir: Path) -> list[str]:
    """
    SCOPE-AS-08: full stack reconstruction with acceptance mapping checks.

    Requires frozen packet, independence decision, mode-5 grant, runtime path,
    PF/PCS exports, and append-only outcome link artifacts.
    """
    steps = reconstruct_chain(scenario_dir)
    errors: list[str] = []
    name = scenario_dir.name
    manifest = _load(scenario_dir / "manifest.json") if (
        scenario_dir / "manifest.json"
    ).is_file() else {}
    expected = _load(scenario_dir / "expected_verification.json") if (
        scenario_dir / "expected_verification.json"
    ).is_file() else {}

    packet_path = _find_packet(scenario_dir)
    if packet_path is None:
        raise ValueError(f"{name}: institutional stack requires packet")
    packet = _load(packet_path)
    decision = _load(scenario_dir / "scope_decision.json")
    grant = _load(scenario_dir / "scope_grant.json")

    # AS-01 frozen packet
    if not isinstance(packet.get("content_revision"), int) or packet["content_revision"] < 1:
        errors.append("packet missing content_revision>=1")
    if not packet.get("packet_hash") or not verify_hash(packet, "packet_hash"):
        errors.append("packet_hash missing or mismatched (frozen packet required)")
    if not packet.get("action_chain_id"):
        errors.append("packet missing action_chain_id")
    else:
        steps.append("AS-01 frozen packet + action_chain_id")

    # AS-02 independence
    independence = (decision.get("reviewer") or {}).get("independence") or {}
    if not independence.get("independence_schema_version"):
        errors.append("decision missing reviewer.independence block")
    elif "conflict_declaration" not in independence:
        errors.append("independence missing conflict_declaration")
    else:
        steps.append("AS-02 independence block")

    # AS-03 mode 5 (authorizing path for this fixture)
    review_mode = packet.get("review_mode") or manifest.get("review_mode")
    if review_mode != "bounded_execution_grant":
        errors.append(
            f"institutional stack requires review_mode=bounded_execution_grant, "
            f"got {review_mode!r}"
        )
    else:
        steps.append("AS-03 mode bounded_execution_grant")

    # AS-04 grant bindings
    as04_errors_before = len(errors)
    src = grant.get("source") or {}
    if src.get("action_chain_id") != packet.get("action_chain_id"):
        errors.append("grant source.action_chain_id mismatch vs packet")
    env = (
        (grant.get("authorization") or {})
        .get("authorization_envelope", {})
        .get("environment")
        or {}
    )
    for key in ("tenant_id", "project_id", "institution_id"):
        if not env.get(key):
            errors.append(f"grant environment.{key} missing")
    exp = (
        (grant.get("authorization") or {})
        .get("authorization_envelope", {})
        .get("expiration")
        or {}
    )
    top_exp = grant.get("expiration") or {}
    if not exp.get("absolute_expiration") and not top_exp.get("absolute_expiration"):
        errors.append("grant missing absolute_expiration")
    prov = grant.get("provenance") or {}
    if not prov.get("revocation_policy_id") or not prov.get("ledger_revoke_path"):
        errors.append("grant missing revocation provenance")
    if len(errors) == as04_errors_before:
        steps.append("AS-04 grant bindings")

    # AS-05 runtime + exports (always required for institutional stack)
    try:
        runtime_steps = reconstruct_runtime_path(scenario_dir)
        steps.extend(runtime_steps)
        steps.append("AS-05 runtime reconstructable")
    except Exception as exc:
        errors.append(f"AS-05 runtime: {exc}")

    # AS-06 outcome link append-only
    link_path = scenario_dir / "outcome_link.json"
    if not link_path.is_file():
        errors.append("outcome_link.json missing")
    else:
        link = _load(link_path)
        if link.get("action_chain_id") != packet.get("action_chain_id"):
            errors.append("outcome_link action_chain_id mismatch")
        if link.get("decision_hash") != decision.get("decision_hash"):
            errors.append("outcome_link decision_hash mismatch")
        if not link.get("outcome_hash") or not verify_hash(link, "outcome_hash"):
            errors.append("outcome_link outcome_hash missing or mismatched")
        events = _ledger_events(scenario_dir)
        if not any(e.get("event_type") == "outcome_link" for e in events):
            errors.append("ledger missing outcome_link event")
        steps.append("AS-06 outcome_link append-only")

    refl_path = scenario_dir / "reviewer_reflection.json"
    if refl_path.is_file():
        reflection = _load(refl_path)
        if reflection.get("decision_hash") != decision.get("decision_hash"):
            errors.append("reviewer_reflection decision_hash mismatch")
        steps.append("AS-06 reviewer_reflection present")

    # AS-07 claim boundary pointer (metrics tested offline; no truth claim here)
    acceptance = expected.get("acceptance_mapping") or {}
    if (scenario_dir / "acceptance_mapping.json").is_file():
        acceptance = _load(scenario_dir / "acceptance_mapping.json")
    required_keys = {
        "immutable_packet_per_review",
        "reviewer_independence_evidence",
        "shadow_cannot_authorize",
        "grants_bound_to_approved_action",
        "runtime_reconstructable",
        "outcomes_append_only",
        "metrics_without_scientific_truth_claims",
        "pilot_release_and_reconstruction",
    }
    if not required_keys.issubset(set(acceptance)):
        errors.append(
            "acceptance_mapping incomplete: missing "
            + ", ".join(sorted(required_keys - set(acceptance)))
        )
    else:
        steps.append("AS-07/AS-08 acceptance mapping present")

    # Checksums when declared
    checksums = expected.get("checksums") or {}
    if checksums:
        import hashlib

        for rel, expected_hash in checksums.items():
            path = scenario_dir / rel
            if not path.is_file():
                errors.append(f"checksum target missing: {rel}")
                continue
            data = path.read_bytes()
            if path.suffix.lower() == ".json":
                data = data.replace(b"\r\n", b"\n")
            actual = f"sha256:{hashlib.sha256(data).hexdigest()}"
            if actual != expected_hash:
                errors.append(f"checksum mismatch: {rel}")
        steps.append("checksums verified")

    if errors:
        raise ValueError(f"{name}: " + "; ".join(errors))
    steps.append("AS-08 institutional stack OK")
    return steps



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
        # Runtime evidence path (SCOPE-AS-05) when subtypes are present.
        raw = ledger_path.read_text(encoding="utf-8")
        if any(
            s in raw
            for s in (
                EVENT_RUNTIME_PREFLIGHT,
                EVENT_RUNTIME_CONSUME,
                EVENT_RUNTIME_BLOCKED,
            )
        ):
            steps.extend(reconstruct_runtime_path(scenario_dir))

    for export_name in ("pf_obligation.json", "pcs_manifest.json", "release_manifest.json"):
        if (scenario_dir / export_name).is_file():
            steps.append(f"{export_name} present")

    if warnings:
        steps.append("warnings=" + ",".join(warnings[:3]))
    if errors:
        raise ValueError(f"{name}: " + "; ".join(errors))
    return steps


def _resolve_scenarios(root: Path, scenario: str | None) -> list[Path]:
    """Accept either a fixtures root of scenario dirs, or a single fixture dir."""
    if scenario:
        return [root / scenario]
    if (root / "manifest.json").is_file() and _find_packet(root) is not None:
        return [root]
    return sorted(
        p for p in root.iterdir() if p.is_dir() and (p / "manifest.json").is_file()
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pilot-dir",
        type=Path,
        default=ROOT / "examples" / "pilot",
        help="Pilot fixtures root, or a single fixture directory with manifest.json",
    )
    parser.add_argument("--scenario", type=str, default=None, help="Single scenario directory name")
    parser.add_argument(
        "--runtime-only",
        action="store_true",
        help="Only reconstruct preflight->consume->export (SCOPE-AS-05)",
    )
    parser.add_argument(
        "--institutional-stack",
        action="store_true",
        help="SCOPE-AS-08 full stack checks (freeze/independence/mode5/runtime/outcomes)",
    )
    args = parser.parse_args(argv)
    root = args.pilot_dir
    scenarios = _resolve_scenarios(root, args.scenario)
    if not scenarios:
        print(f"No scenarios found under {root}", file=sys.stderr)
        return 1
    failed = 0
    for scenario in scenarios:
        try:
            if args.institutional_stack:
                steps = reconstruct_institutional_stack(scenario)
            elif args.runtime_only:
                steps = reconstruct_runtime_path(scenario)
            else:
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
