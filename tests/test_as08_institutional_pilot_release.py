"""SCOPE-AS-08: institutional pilot release fixture + offline gates."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.reconstruct_pilot_chain import (  # noqa: E402
    reconstruct_chain,
    reconstruct_institutional_stack,
    reconstruct_runtime_path,
)
from scripts.verify_pilot_fixtures import file_sha256, verify_scenario  # noqa: E402

FIXTURE = ROOT / "examples" / "institutional_pilot_as"
RUNBOOKS = ROOT / "docs" / "runbooks"
ADR_0010 = ROOT / "docs" / "adr" / "0010-institutional-pilot-release-boundaries.md"
AS_TESTS = [
    ROOT / "tests" / f"test_as{i:02d}_{suffix}.py"
    for i, suffix in (
        (1, "packet_freeze"),
        (2, "reviewer_independence"),
        (3, "pilot_modes"),
        (4, "grant_hardening"),
        (5, "runtime_evidence"),
        (6, "outcome_feedback"),
        (7, "quality_metrics"),
        (8, "institutional_pilot_release"),
    )
]


REQUIRED_RUNBOOKS = (
    "README.md",
    "deployment.md",
    "identity.md",
    "key_management.md",
    "review_operations.md",
    "incident_revoke.md",
)

REQUIRED_FIXTURE_FILES = (
    "manifest.json",
    "expected_verification.json",
    "scope_review_packet.json",
    "scope_decision.json",
    "scope_grant.json",
    "scope_events.jsonl",
    "pf_obligation.json",
    "release_manifest.json",
    "outcome_link.json",
    "reviewer_reflection.json",
    "summary.json",
    "acceptance_mapping.json",
    "README.md",
)


def test_runbooks_and_adr_present() -> None:
    for name in REQUIRED_RUNBOOKS:
        path = RUNBOOKS / name
        assert path.is_file(), f"missing runbook {name}"
        assert path.stat().st_size > 100
    assert ADR_0010.is_file()
    text = ADR_0010.read_text(encoding="utf-8")
    assert "Non-claims" in text
    assert "live IdP" in text or "Live IdP" in text


def test_fixture_inventory_complete() -> None:
    for name in REQUIRED_FIXTURE_FILES:
        assert (FIXTURE / name).is_file(), f"missing fixture file {name}"
    # Private keys must not ship
    assert not (FIXTURE / "keys" / "reviewer.pem").exists()
    assert not (FIXTURE / "keys" / "issuer.pem").exists()
    assert (FIXTURE / "keys" / "SEEDS.md").is_file()


def test_as01_through_as07_test_modules_present() -> None:
    for path in AS_TESTS[:-1]:
        assert path.is_file(), f"missing adversarial suite module {path.name}"


def test_acceptance_mapping_covers_work_order() -> None:
    mapping = json.loads((FIXTURE / "acceptance_mapping.json").read_text(encoding="utf-8"))
    assert mapping["immutable_packet_per_review"] == "AS-01"
    assert mapping["reviewer_independence_evidence"] == "AS-02"
    assert mapping["shadow_cannot_authorize"] == "AS-03"
    assert mapping["grants_bound_to_approved_action"] == "AS-04"
    assert mapping["runtime_reconstructable"] == "AS-05"
    assert mapping["outcomes_append_only"] == "AS-06"
    assert mapping["metrics_without_scientific_truth_claims"] == "AS-07"
    assert mapping["pilot_release_and_reconstruction"] == "AS-08"


def test_fixture_checksums_and_schemas() -> None:
    errors = verify_scenario(FIXTURE)
    assert errors == [], errors


def test_reconstruct_institutional_stack() -> None:
    steps = reconstruct_institutional_stack(FIXTURE)
    joined = " -> ".join(steps)
    assert "AS-01" in joined
    assert "AS-02" in joined
    assert "AS-03" in joined
    assert "AS-04" in joined
    assert "AS-05" in joined
    assert "AS-06" in joined
    assert "AS-08 institutional stack OK" in joined
    # Runtime path also reconstructs alone
    runtime = reconstruct_runtime_path(FIXTURE)
    assert any("preflight" in s for s in runtime)
    assert any("consume" in s for s in runtime)


def test_reconstruct_cli_institutional_stack() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "reconstruct_pilot_chain.py"),
            "--pilot-dir",
            str(FIXTURE),
            "--institutional-stack",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "[PASS]" in proc.stdout


def test_offline_gates_script_lists_as_suite() -> None:
    script = (ROOT / "scripts" / "run_institutional_offline_gates.py").read_text(
        encoding="utf-8"
    )
    for path in AS_TESTS:
        assert path.name in script


def test_security_md_pins_threat_model_and_private_disclosure() -> None:
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "security/advisories" in security.lower() or "Security Advisories" in security
    assert "threat_model.md" in security
    assert "threat_model_version" in security or "Threat model version" in security


def test_definition_of_done_marks_as08_in_repo_items() -> None:
    dod = (ROOT / "docs" / "definition_of_done.md").read_text(encoding="utf-8")
    assert "institutional_pilot_as" in dod or "SCOPE-AS-08" in dod
    assert "ADR-0010" in dod
    assert "live IdP" in dod or "IdP still external" in dod


def test_expected_checksum_stable_for_packet() -> None:
    expected = json.loads(
        (FIXTURE / "expected_verification.json").read_text(encoding="utf-8")
    )
    packet_hash = expected["checksums"]["scope_review_packet.json"]
    assert file_sha256(FIXTURE / "scope_review_packet.json") == packet_hash


def test_chain_linkage_action_chain_id() -> None:
    packet = json.loads((FIXTURE / "scope_review_packet.json").read_text(encoding="utf-8"))
    decision = json.loads((FIXTURE / "scope_decision.json").read_text(encoding="utf-8"))
    grant = json.loads((FIXTURE / "scope_grant.json").read_text(encoding="utf-8"))
    link = json.loads((FIXTURE / "outcome_link.json").read_text(encoding="utf-8"))
    chain = packet["action_chain_id"]
    decision_chain = decision.get("action_chain_id") or (
        (decision.get("source") or {}).get("action_chain_id")
    )
    assert decision_chain == chain
    assert (grant.get("source") or {}).get("action_chain_id") == chain
    assert link["action_chain_id"] == chain
    assert packet["review_mode"] == "bounded_execution_grant"
    steps = reconstruct_chain(FIXTURE)
    assert steps


@pytest.mark.parametrize(
    "rel",
    [
        "scope_review_packet.json",
        "scope_decision.json",
        "scope_grant.json",
        "outcome_link.json",
    ],
)
def test_fixture_hashes_verify(rel: str) -> None:
    from scope.hash import verify_hash

    artifact = json.loads((FIXTURE / rel).read_text(encoding="utf-8"))
    field = {
        "scope_review_packet.json": "packet_hash",
        "scope_decision.json": "decision_hash",
        "scope_grant.json": "grant_hash",
        "outcome_link.json": "outcome_hash",
    }[rel]
    assert verify_hash(artifact, field)
