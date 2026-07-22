"""Completed-session export pack and per-reviewer credential isolation."""

from __future__ import annotations

import json
from pathlib import Path

from scope import ScopeEngine
from scope.session_export import export_session_pack

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"


def _a6_packet(engine: ScopeEngine) -> dict:
    return engine.create_packet(
        {"record_id": "AKTA-EXPORT-1", "scientific_action_type": "A6_experimental_planning"},
        {
            "akta_admissibility": "review_required",
            "scientific_action_type": "A6_experimental_planning",
            "requested_action": "plan_validation",
            "requested_tool": "experiment_planner.create_validation_plan",
            "requested_scope": "single_validation_plan",
            "scientific_context": {
                "protocol_version": "protocol_v1",
                "evidence_state": "E1_hypothesis",
            },
        },
    )


def test_session_export_pack_and_credential_isolation(tmp_path: Path) -> None:
    engine = ScopeEngine.from_policy_dir(POLICY, ledger_path=tmp_path / "events.jsonl")
    packet = _a6_packet(engine)
    session = engine.create_review_session(packet)

    d1 = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "r_a", "role": "domain_scientist"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "rationale": "ok",
        },
    )
    d1["identity_credential_ref"] = "cred:r_a"
    d1["signing_provider"] = "local_pem"
    d1["signing_key_id"] = "key:r_a"
    d1["reviewer_public_key_ref"] = "sha256:" + ("a" * 64)
    d1["decision_signature"] = "sig_a"
    d1["identity_assurance_level"] = "IAL1"
    d1["signing_assurance_level"] = "SAL1"
    session.add_vote(d1, replace=True)

    d2 = engine.submit_session_decision(
        session,
        packet,
        {"reviewer_id": "r_b", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "single_validation_plan",
            "rationale": "ok",
        },
    )
    d2["identity_credential_ref"] = "cred:r_b"
    d2["signing_provider"] = "kms"
    d2["signing_key_id"] = "key:r_b"
    d2["reviewer_public_key_ref"] = "sha256:" + ("b" * 64)
    d2["decision_signature"] = "sig_b"
    d2["identity_assurance_level"] = "IAL2"
    d2["signing_assurance_level"] = "SAL2"
    session.add_vote(d2, replace=True)

    by_id = {v["reviewer_id"]: v for v in session.votes}
    assert by_id["r_a"]["identity_credential_ref"] == "cred:r_a"
    assert by_id["r_b"]["identity_credential_ref"] == "cred:r_b"
    assert by_id["r_a"]["signing_key_id"] != by_id["r_b"]["signing_key_id"]
    assert by_id["r_a"]["signing_provider"] != by_id["r_b"]["signing_provider"]

    resolution = session.resolve()
    out = tmp_path / "pack"
    written = export_session_pack(
        session,
        packet=packet,
        decisions=[d1, d2],
        resolution=resolution,
        grant={"grant_id": "SCOPE-GRANT-test", "authorization": {}},
        out_dir=out,
    )

    assert (out / "scope_review_session.json").is_file()
    assert (out / "scope_session_resolution.json").is_file()
    assert (out / "scope_grant.json").is_file()
    assert (out / "summary.json").is_file()
    assert any(p.name.startswith("scope_vote_") for p in out.iterdir())
    assert any(p.name.startswith("scope_decision_") for p in out.iterdir())

    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["session_id"] == session.session_id
    assert "summary_hash" in summary
    assert "scope_review_session" in written

    via_engine = engine.export_session_pack(
        session, packet, [d1, d2], grant={"grant_id": "g2"}, out_dir=tmp_path / "pack2"
    )
    assert Path(via_engine["summary"]).is_file()
