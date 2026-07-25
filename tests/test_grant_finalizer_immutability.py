"""P0-3 immutable grant finalizer tests (deep freeze, canonical bytes, parse)."""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

import pytest
import yaml

from scientific_authorization_contracts.grant import is_untrusted_grant_dict

from scope import ScopeEngine
from scope.grant_finalizer import (
    CanonicalGrantBytes,
    FinalizedGrant,
    GrantDraft,
    assemble_all_fields,
    finalize_and_sign_grant,
    freeze_grant,
    parse_grant_dict,
    thaw_grant,
    to_canonical_grant_bytes,
)
from scope.hash import verify_hash
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger
from tests.grant_hardening_helpers import institutional_approval
from tests.independence_helpers import independence_reviewer

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "protocol_change_review"
POLICY = ROOT / "policy"

# Stable fixture hashes (sha256: + 64 hex) for direct GrantDraft construction.
FIXTURE_PACKET_HASH = "sha256:" + ("c3" * 32)
FIXTURE_DECISION_HASH = "sha256:" + ("d4" * 32)
FIXTURE_AKTA_RECORD_HASH = "sha256:" + ("a1" * 32)
FIXTURE_REVIEW_TRIGGER_HASH = "sha256:" + ("b2" * 32)


def _approval_input(engine: ScopeEngine, scope: str = "protocol_draft") -> dict:
    return institutional_approval(engine, scope)


def _write_org_rbac(policy_dir: Path, members: dict[str, list[str]]) -> None:
    org_rbac = {
        "version": "scope-core-v1.0",
        "org_units": {
            "genomics_lab": {
                "tenant_id": "lab-a",
                "members": {rid: {"roles": roles} for rid, roles in members.items()},
            }
        },
        "delegations": [],
        "role_permissions": {
            role: {"can_submit_decisions": True, "can_vote_in_session": True}
            for role in sorted({r for roles in members.values() for r in roles})
        },
    }
    (policy_dir / "org_rbac.yaml").write_text(yaml.safe_dump(org_rbac), encoding="utf-8")


def _engine_with_registry(
    tmp_path: Path,
    reviewer_id: str,
    key: Path,
    pub: Path,
    *,
    roles: list[str] | None = None,
) -> ScopeEngine:
    policy_dir = tmp_path / "policy"
    if policy_dir.exists():
        shutil.rmtree(policy_dir)
    shutil.copytree(POLICY, policy_dir)
    signer = Ed25519Signer(key)
    registry = {
        "version": "test-registry-v1",
        "reviewers": {
            reviewer_id: {
                "public_key_ref": signer.public_key_ref(),
                "public_key_file": str(pub),
                "status": "active",
                "identity_assurance_floor": "IAL3",
                "tenant_id": "lab-a",
            }
        },
    }
    (policy_dir / "reviewer_key_registry.yaml").write_text(
        yaml.safe_dump(registry), encoding="utf-8"
    )
    _write_org_rbac(policy_dir, {reviewer_id: roles or ["protocol_owner"]})
    return ScopeEngine.from_policy_dir(
        policy_dir,
        tenant_id="lab-a",
        ledger=SqliteScopeLedger(tmp_path / "ledger.sqlite", tenant_id="lab-a"),
        issuer_verifier=Ed25519Signer(key),
        require_production_deps=False,
    )


def _issue_signed_grant(tmp_path: Path) -> tuple[FinalizedGrant, Ed25519Signer]:
    key = tmp_path / "reviewer.pem"
    pub = tmp_path / "reviewer.pub"
    Ed25519Signer.generate_keypair(key, pub)
    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    issuer = Ed25519Signer(issuer_key)

    engine = _engine_with_registry(tmp_path, "r1", key, pub)
    packet = engine.create_packet(
        EX / "akta_record.json",
        EX / "review_trigger.json",
        review_mode="bounded_execution_grant",
    )
    decision = engine.submit_decision(
        packet,
        independence_reviewer("r1"),
        _approval_input(engine),
    )
    signed = engine.sign_decision(decision, Ed25519Signer(key))
    grant = engine.issue_grant(packet, signed, issuer_signer=issuer)
    return grant, issuer


def test_nested_dict_and_list_mutation_rejected(tmp_path) -> None:
    grant, _issuer = _issue_signed_grant(tmp_path)

    assert isinstance(grant, FinalizedGrant)
    assert grant.frozen
    assert isinstance(grant["authorization"]["allowed_tools"], tuple)

    with pytest.raises(TypeError, match="immutable"):
        grant["grant_id"] = "SCOPE-GRANT-TAMPERED"

    with pytest.raises(TypeError, match="immutable"):
        grant["authorization"]["allowed_tools"] = ("evil.tool",)

    with pytest.raises(AttributeError):
        grant["authorization"]["allowed_tools"].append("evil.tool")  # type: ignore[attr-defined]

    nested = grant["source"]["decision_signature_refs"]
    assert isinstance(nested, tuple)
    with pytest.raises(TypeError, match="immutable"):
        nested[0]["decision_id"] = "tampered"  # type: ignore[index]


def test_thaw_round_trip_preserves_values(tmp_path) -> None:
    grant, issuer = _issue_signed_grant(tmp_path)
    thawed = thaw_grant(grant)
    assert isinstance(thawed["authorization"]["allowed_tools"], list)
    assert thawed["grant_hash"] == grant["grant_hash"]
    assert verify_hash(thawed, "grant_hash")
    engine = _engine_with_registry(
        tmp_path / "verify",
        "r1",
        tmp_path / "reviewer.pem",
        tmp_path / "reviewer.pub",
    )
    assert engine.verify_grant(thawed, issuer)


def test_signature_over_persisted_canonical_bytes(tmp_path) -> None:
    grant, issuer = _issue_signed_grant(tmp_path)
    persisted = to_canonical_grant_bytes(grant)
    assert isinstance(persisted, bytes)
    assert type(persisted) is bytes or isinstance(persisted, CanonicalGrantBytes)

    # Round-trip via JSON parse must mark untrusted until re-verify.
    loaded = json.loads(persisted.decode("utf-8"))
    parsed = parse_grant_dict(loaded)
    assert is_untrusted_grant_dict(parsed)
    assert parsed["_untrusted_parse"] is True

    engine = _engine_with_registry(
        tmp_path / "verify2",
        "r1",
        tmp_path / "reviewer.pem",
        tmp_path / "reviewer.pub",
    )
    assert engine.verify_grant(parsed, issuer)
    assert verify_hash(parsed, "grant_hash")
    assert to_canonical_grant_bytes(parsed) == persisted


def test_source_chain_hashes_bound_on_issued_grant(tmp_path) -> None:
    grant, _issuer = _issue_signed_grant(tmp_path)
    source = grant["source"]
    for key in (
        "packet_hash",
        "decision_hash",
        "akta_record_hash",
        "review_trigger_hash",
    ):
        value = source[key]
        assert isinstance(value, str)
        assert value.startswith("sha256:")
        assert len(value) == len("sha256:") + 64
    assert source["akta_record_hash"] == FIXTURE_AKTA_RECORD_HASH
    assert source["review_trigger_hash"] == FIXTURE_REVIEW_TRIGGER_HASH


def test_finalize_requires_source_hashes() -> None:
    from scope.errors import GrantValidationError

    body = {
        "grant_id": "SCOPE-GRANT-TEST",
        "grant_version": "2.2.0",
        "created_at": "2026-01-01T00:00:00Z",
        "source": {
            "packet_id": "pkt",
            "decision_id": "dec",
            "akta_record_id": "akta",
        },
        "authorization": {
            "authorization_envelope": {
                "family": "protocol",
                "operation": "draft",
                "allowed_tools": [],
            },
            "allowed_tools": [],
        },
        "constraints": {},
        "expiration": {},
        "provenance": {
            "scope_policy_hash": "sha256:" + ("11" * 32),
            "signing_assurance_level": "SAL0",
            "identity_assurance_level": "IAL0",
        },
        "issuer": {"issuer_identity": "test"},
    }
    with pytest.raises(GrantValidationError, match="source missing"):
        finalize_and_sign_grant(GrantDraft(body=copy.deepcopy(body)), require_signature=False)


def test_finalize_with_fixture_source_hashes() -> None:
    """assemble_all_fields accepts stable fixture source hashes."""
    from scope.grant_finalizer import assemble_all_fields

    body = {
        "grant_id": "SCOPE-GRANT-FIXED",
        "grant_version": "2.2.0",
        "created_at": "2026-01-01T00:00:00Z",
        "source": {
            "packet_id": "pkt-1",
            "packet_hash": FIXTURE_PACKET_HASH,
            "decision_id": "dec-1",
            "decision_hash": FIXTURE_DECISION_HASH,
            "akta_record_id": "AKTA-SAR-000001",
            "akta_record_hash": FIXTURE_AKTA_RECORD_HASH,
            "review_trigger_id": "AKTA-REVTRIG-000001",
            "review_trigger_hash": FIXTURE_REVIEW_TRIGGER_HASH,
            "action_chain_id": "11111111-1111-4111-8111-111111111111",
            "artifact_digests": {
                "akta_record": FIXTURE_AKTA_RECORD_HASH,
                "review_trigger": FIXTURE_REVIEW_TRIGGER_HASH,
            },
        },
        "authorization": {
            "authorization_envelope": {
                "family": "protocol",
                "operation": "draft",
                "allowed_tools": ["protocol_editor.draft"],
            },
            "allowed_tools": ["protocol_editor.draft"],
        },
        "constraints": {
            "project_id": "demo_project",
            "protocol_version": "protocol_v3",
        },
        "expiration": {"expires_after": []},
        "provenance": {
            "scope_policy_hash": "sha256:" + ("11" * 32),
            "signing_assurance_level": "SAL0",
            "identity_assurance_level": "IAL0",
        },
        "issuer": {"issuer_identity": "scope-authorization-service"},
    }
    complete = assemble_all_fields(GrantDraft(body=body))
    frozen = freeze_grant(complete)
    assert isinstance(frozen["authorization"]["allowed_tools"], tuple)
    assert frozen["source"]["packet_hash"] == FIXTURE_PACKET_HASH
