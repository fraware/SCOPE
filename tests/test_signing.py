"""Tests for signed decisions and grants (Priority 4)."""

from pathlib import Path

import pytest

from scope import ScopeEngine
from scope.signing import Ed25519Signer

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "protocol_change_review"


def test_sign_and_verify_decision(tmp_path):
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)

    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {"type": "approve_narrower_scope", "approved_scope": "protocol_draft", "rationale": "ok"},
    )
    signer = Ed25519Signer(key)
    signed = engine.sign_decision(decision, signer)
    assert signed["decision_signature"]
    assert signed["signature_algorithm"] == "ed25519"
    assert engine.verify_decision(signed, signer)


def test_sign_and_verify_grant(tmp_path):
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)

    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {"type": "approve_narrower_scope", "approved_scope": "protocol_draft", "rationale": "ok"},
    )
    grant = engine.issue_grant(packet, decision)
    from scope.grant_finalizer import thaw_grant

    signer = Ed25519Signer(key)
    with pytest.warns(DeprecationWarning, match="sign_grant is deprecated"):
        signed = engine.sign_grant(thaw_grant(grant), signer)
    assert signed["grant_signature"]
    assert engine.verify_grant(signed, signer)


def test_tamper_detection(tmp_path):
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)

    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {"type": "approve_narrower_scope", "approved_scope": "protocol_draft", "rationale": "ok"},
    )
    signer = Ed25519Signer(key)
    signed = engine.sign_decision(decision, signer)
    signed["decision_hash"] = "sha256:" + "0" * 64
    assert not engine.verify_decision(signed, signer)


def test_production_mode_unsigned_submit_ok_grant_blocked(monkeypatch, tmp_path):
    """Unsigned submit allowed; grant issue blocked until signed.

    Production forbids approved_scope-only approvals, so the decision must
    carry an approved_authorization_envelope while remaining unsigned.
    Production also requires a signed authorization manifest on the engine.
    """
    import shutil

    from scope.errors import GrantValidationError
    from scope.scopes import envelope_for_scope
    from scope.sqlite_ledger import SqliteScopeLedger
    from tests.manifest_helpers import install_signed_manifest

    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    policy_dir = tmp_path / "policy"
    shutil.copytree(ROOT / "policy", policy_dir)
    out, _key, pub, _signed = install_signed_manifest(policy_dir, tmp_path)
    engine = ScopeEngine.from_policy_dir(
        policy_dir,
        ledger=SqliteScopeLedger(tmp_path / "led.sqlite"),
        stored_manifest_path=out,
        manifest_public_key_path=pub,
        require_manifest_signature=True,
        require_production_deps=False,
    )
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    envelope = envelope_for_scope("protocol_draft", engine.policy).to_dict()
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_authorization_envelope": envelope,
            "approved_scope": "protocol_draft",
            "rationale": "ok",
        },
    )
    assert decision.get("signature_required") is True
    with pytest.raises(GrantValidationError, match="signed decision"):
        engine.issue_grant(packet, decision)


def test_pcs_export_includes_signatures(tmp_path):
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)

    from adapters.pcs.export_artifact import export_pcs_artifact
    from scope.grant_finalizer import thaw_grant

    engine = ScopeEngine.from_policy_dir(ROOT / "policy")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {"type": "approve_narrower_scope", "approved_scope": "protocol_draft", "rationale": "ok"},
    )
    signer = Ed25519Signer(key)
    signed_dec = engine.sign_decision(decision, signer)
    # Unsigned decision path for grant; then admin re-sign (deprecated) for export fixture.
    grant = thaw_grant(engine.issue_grant(packet, decision))
    with pytest.warns(DeprecationWarning, match="sign_grant is deprecated"):
        signed_grant = engine.sign_grant(grant, signer)
    out = export_pcs_artifact(packet, signed_dec, signed_grant, tmp_path / "pcs")
    import json

    manifest = json.loads((out / "release_manifest.json").read_text())
    assert manifest.get("decision_signature")
    assert manifest.get("grant_signature")
