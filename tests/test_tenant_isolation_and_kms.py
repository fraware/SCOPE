"""Multi-tenant isolation and KMS/HSM SAL4 attestation tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from scope.errors import LedgerError, ScopeValidationError
from scope.kms_attestation import (
    compute_attestation_hash,
    record_kms_provenance,
    verify_kms_attestation,
)
from scope.signing import Ed25519Signer
from scope.signing_assurance import KmsHttpSigner, resolve_signing_assurance_level_verified
from scope.sqlite_ledger import SqliteScopeLedger


def test_sqlite_cross_tenant_read_write_denied(tmp_path: Path) -> None:
    db = tmp_path / "ledger.sqlite"
    a = SqliteScopeLedger(db, tenant_id="lab-a")
    b = SqliteScopeLedger(db, tenant_id="lab-b")
    a.append("packet_created", packet_id="p-a")
    b.append("packet_created", packet_id="p-b")
    assert len(a.events()) == 1
    assert a.events()[0]["packet_id"] == "p-a"
    assert len(b.events()) == 1
    assert b.events()[0]["packet_id"] == "p-b"
    with pytest.raises(LedgerError, match="Cross-tenant"):
        a.events(tenant_id="lab-b")
    with pytest.raises(LedgerError, match="Cross-tenant"):
        a.append("grant_issued", tenant_id="lab-b", grant_id="g1")
    a.close()
    b.close()


def test_sqlite_empty_tenant_rejected(tmp_path: Path) -> None:
    with pytest.raises(LedgerError, match="non-empty tenant_id"):
        SqliteScopeLedger(tmp_path / "x.sqlite", tenant_id="")


def test_sqlite_auth_artifact_tenant_bound(tmp_path: Path) -> None:
    db = tmp_path / "auth.sqlite"
    a = SqliteScopeLedger(db, tenant_id="lab-a")
    decision = {"decision_id": "SCOPE-DEC-" + ("a" * 32), "decision": {"type": "approve"}}
    grant = {"grant_id": "SCOPE-GRANT-" + ("b" * 32), "authorization": {}}
    a.persist_auth_transaction(decision=decision, grant=grant)
    assert a.get_auth_artifact(decision["decision_id"]) is not None
    b = SqliteScopeLedger(db, tenant_id="lab-b")
    assert b.get_auth_artifact(decision["decision_id"]) is None
    a.close()
    b.close()


def test_postgres_rls_sql_present() -> None:
    from scope.postgres_ledger import SCHEMA_SQL

    assert "ENABLE ROW LEVEL SECURITY" in SCHEMA_SQL
    assert "FORCE ROW LEVEL SECURITY" in SCHEMA_SQL
    assert "app.current_tenant" in SCHEMA_SQL
    assert "scope_ledger_tenant_isolation" in SCHEMA_SQL
    assert "auth_artifacts" in SCHEMA_SQL
    assert "scope_auth_artifacts_tenant_isolation" in SCHEMA_SQL


def _registry_entry(key_id: str, *, status: str = "active") -> dict:
    payload = {
        "provider": "kms",
        "key_id": key_id,
        "algorithm": "Ed25519",
        "certificate_hash": f"sha256:{'c' * 64}",
        "public_key_ref": f"kms:{key_id}",
        "status": status,
        "not_before": "2020-01-01T00:00:00Z",
        "not_after": "2099-01-01T00:00:00Z",
    }
    payload["attestation_hash"] = compute_attestation_hash(payload)
    return payload


def test_kms_attestation_success_and_provenance() -> None:
    key_id = "key-prod-1"
    registry = {"keys": {key_id: _registry_entry(key_id)}}
    attestation = verify_kms_attestation(key_id=key_id, registry=registry)
    assert attestation.status == "active"
    artifact = record_kms_provenance({"grant_id": "g1"}, attestation)
    assert artifact["provenance"]["kms_attestation_hash"] == attestation.attestation_hash
    assert (
        resolve_signing_assurance_level_verified(
            {"decision_id": "d1", "decision_signature": "x"},
            provider_name="kms",
            signature_verified=True,
            kms_attestation_verified=True,
        )
        == "SAL4"
    )


def test_kms_attestation_revocation_and_rotation() -> None:
    key_id = "key-revoked"
    registry = {"keys": {key_id: _registry_entry(key_id, status="revoked")}}
    with pytest.raises(ScopeValidationError, match="revoked"):
        verify_kms_attestation(key_id=key_id, registry=registry)

    rotated = _registry_entry("key-new")
    rotated["rotated_from"] = "key-old"
    rotated["attestation_hash"] = compute_attestation_hash(rotated)
    registry2 = {
        "keys": {
            "key-new": rotated,
            "key-old": _registry_entry("key-old", status="rotated_out"),
        }
    }
    ok = verify_kms_attestation(key_id="key-new", registry=registry2)
    assert ok.rotated_from == "key-old"
    with pytest.raises(ScopeValidationError, match="rotated_out"):
        verify_kms_attestation(key_id="key-old", registry=registry2)


def test_kms_attestation_tamper_detected() -> None:
    key_id = "key-tamper"
    entry = _registry_entry(key_id)
    entry["attestation_hash"] = f"sha256:{'0' * 64}"
    with pytest.raises(ScopeValidationError, match="attestation_hash mismatch"):
        verify_kms_attestation(key_id=key_id, registry={"keys": {key_id: entry}})


def test_kms_http_signer_verify_success_and_failure(tmp_path: Path) -> None:
    key = tmp_path / "kms.pem"
    pub = tmp_path / "kms.pub"
    Ed25519Signer.generate_keypair(key, pub)
    kms = KmsHttpSigner(endpoint="http://kms.test", key_id="k1", public_key_path=pub)
    payload = {"grant_hash": f"sha256:{'a' * 64}"}
    # Sign digest bytes directly as KMS.verify expects
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = serialization.load_pem_private_key(key.read_bytes(), password=None)
    assert isinstance(priv, Ed25519PrivateKey)
    sig = base64.b64encode(priv.sign(bytes.fromhex("a" * 64))).decode("ascii")
    assert kms.verify(payload, "grant_hash", sig, "kms:k1") is True
    bad_sig = base64.b64encode(b"bad" * 10).decode()
    assert kms.verify(payload, "grant_hash", bad_sig, "kms:k1") is False


def test_kms_without_attestation_caps_at_sal3() -> None:
    assert (
        resolve_signing_assurance_level_verified(
            {"decision_id": "d1", "decision_signature": "x"},
            provider_name="kms",
            signature_verified=True,
            kms_attestation_verified=False,
        )
        == "SAL3"
    )
