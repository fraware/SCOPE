"""Acceptance tests for WORM Object Lock and verified remote ledger acks."""

from __future__ import annotations

import base64
import json
import tempfile
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scope.hash import canonical_json
from scope.ledger_sinks import (
    DeliveringSink,
    LedgerDeliveryError,
    LedgerDeliveryMode,
    LocalAppendSink,
    S3ObjectLockWormSink,
    VerifiedRemoteSink,
)
from scope.merkle import build_inclusion_proof, compute_merkle_root, verify_merkle_inclusion


def _ed25519_keypair(tmp: Path) -> tuple[Path, Path, Ed25519PrivateKey]:
    private = Ed25519PrivateKey.generate()
    priv_path = tmp / "remote.pem"
    pub_path = tmp / "remote.pub"
    priv_path.write_bytes(
        private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv_path, pub_path, private


def _sign_ack(private: Ed25519PrivateKey, ack: dict) -> str:
    payload = canonical_json(
        {
            "event_digest": ack["event_digest"],
            "merkle_root": ack["merkle_root"],
            "remote_signer_key_id": ack["remote_signer_key_id"],
            "timestamp": ack["timestamp"],
            "sequence": ack["sequence"],
        }
    ).encode("utf-8")
    return base64.b64encode(private.sign(payload)).decode("ascii")


def test_local_append_sink_is_not_worm_claim() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "local.jsonl"
        sink = LocalAppendSink(path)
        sink.append({"event_id": "E1"})
        record = json.loads(path.read_text(encoding="utf-8").strip())
        assert record["local_append_ack"] is True
        assert record["worm_ack"] is True  # legacy alias only


def test_s3_object_lock_invokes_lock_apis_and_confirms() -> None:
    client = MagicMock()
    client.get_object_retention.return_value = {"Retention": {"Mode": "COMPLIANCE"}}
    sink = S3ObjectLockWormSink(
        bucket="scope-worm",
        prefix="ledger/",
        mode="COMPLIANCE",
        retain_days=30,
        legal_hold=True,
        confirm_lock=True,
        client=client,
    )
    event = {"event_id": "SCOPE-EVT-WORM1", "event_type": "grant_issued"}
    state = sink.append(event)
    assert state == "worm_object_lock_ack"
    client.put_object.assert_called_once()
    kwargs = client.put_object.call_args.kwargs
    assert kwargs["ObjectLockMode"] == "COMPLIANCE"
    assert "ObjectLockRetainUntilDate" in kwargs
    client.put_object_legal_hold.assert_called_once()
    client.get_object_retention.assert_called_once()
    assert event["worm_lock_confirmed"] is True
    assert event["worm_legal_hold"] is True


def test_s3_object_lock_fail_closed_when_confirmation_mismatches() -> None:
    client = MagicMock()
    client.get_object_retention.return_value = {"Retention": {"Mode": "GOVERNANCE"}}
    sink = S3ObjectLockWormSink(
        bucket="scope-worm",
        mode="COMPLIANCE",
        confirm_lock=True,
        client=client,
    )
    with pytest.raises(urllib.error.URLError, match="confirmation failed"):
        sink.append({"event_id": "SCOPE-EVT-WORM2"})


def test_merkle_inclusion_roundtrip() -> None:
    leaves = [f"sha256:{'a' * 64}", f"sha256:{'b' * 64}", f"sha256:{'c' * 64}"]
    root = compute_merkle_root(leaves)
    proof = build_inclusion_proof(leaves, 1)
    assert verify_merkle_inclusion(leaf_digest=leaves[1], merkle_root=root, proof=proof)
    assert not verify_merkle_inclusion(
        leaf_digest=leaves[1],
        merkle_root=root,
        proof=[{"side": "right", "digest": f"sha256:{'d' * 64}"}],
    )


def test_verified_remote_accepts_signed_ack(tmp_path: Path) -> None:
    _priv, pub, private = _ed25519_keypair(tmp_path)
    event_hash = f"sha256:{'e' * 64}"
    event = {"event_id": "E1", "event_hash": event_hash, "event_type": "grant_issued"}
    ack = {
        "event_digest": event_hash,
        "merkle_root": event_hash,
        "remote_signer_key_id": "remote-1",
        "timestamp": "2026-01-01T00:00:00Z",
        "sequence": 1,
    }
    ack["signature"] = _sign_ack(private, ack)
    sink = VerifiedRemoteSink(
        "http://example.test/ledger",
        verification_public_key_path=pub,
    )
    with patch("urllib.request.urlopen") as mock_open:
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(ack).encode("utf-8")
        mock_open.return_value.__enter__.return_value = mock_resp
        assert sink.append(event) == "verified_remote_ack"


def test_verified_remote_rejects_forged_signature(tmp_path: Path) -> None:
    _priv, pub, private = _ed25519_keypair(tmp_path)
    event_hash = f"sha256:{'e' * 64}"
    event = {"event_id": "E1", "event_hash": event_hash}
    ack = {
        "event_digest": event_hash,
        "merkle_root": event_hash,
        "remote_signer_key_id": "remote-1",
        "timestamp": "2026-01-01T00:00:00Z",
        "sequence": 1,
        "signature": base64.b64encode(b"not-a-real-signature-bytes!!!!!!").decode("ascii"),
    }
    sink = VerifiedRemoteSink(
        "http://example.test/ledger",
        verification_public_key_path=pub,
    )
    with patch("urllib.request.urlopen") as mock_open:
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(ack).encode("utf-8")
        mock_open.return_value.__enter__.return_value = mock_resp
        with pytest.raises(urllib.error.URLError, match="signature verification failed"):
            sink.append(event)


def test_verified_remote_rejects_tampered_digest(tmp_path: Path) -> None:
    _priv, pub, private = _ed25519_keypair(tmp_path)
    event = {"event_id": "E1", "event_hash": f"sha256:{'e' * 64}"}
    ack = {
        "event_digest": f"sha256:{'f' * 64}",
        "merkle_root": f"sha256:{'f' * 64}",
        "remote_signer_key_id": "remote-1",
        "timestamp": "2026-01-01T00:00:00Z",
        "sequence": 1,
    }
    ack["signature"] = _sign_ack(private, ack)
    sink = VerifiedRemoteSink(
        "http://example.test/ledger",
        verification_public_key_path=pub,
    )
    with patch("urllib.request.urlopen") as mock_open:
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(ack).encode("utf-8")
        mock_open.return_value.__enter__.return_value = mock_resp
        with pytest.raises(urllib.error.URLError, match="inclusion proof"):
            sink.append(event)


def test_verified_remote_rejects_sequence_replay(tmp_path: Path) -> None:
    _priv, pub, private = _ed25519_keypair(tmp_path)
    event_hash = f"sha256:{'e' * 64}"
    event = {"event_id": "E1", "event_hash": event_hash}
    ack = {
        "event_digest": event_hash,
        "merkle_root": event_hash,
        "remote_signer_key_id": "remote-1",
        "timestamp": "2026-01-01T00:00:00Z",
        "sequence": 7,
    }
    ack["signature"] = _sign_ack(private, ack)
    sink = VerifiedRemoteSink(
        "http://example.test/ledger",
        verification_public_key_path=pub,
    )
    with patch("urllib.request.urlopen") as mock_open:
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(ack).encode("utf-8")
        mock_open.return_value.__enter__.return_value = mock_resp
        sink.append(event)
        with pytest.raises(urllib.error.URLError, match="replay"):
            sink.append(event)


def test_authoritative_remote_fails_without_sinks() -> None:
    delivering = DeliveringSink([], authoritative_remote=True)
    with pytest.raises(LedgerDeliveryError, match="Authoritative remote"):
        delivering.deliver_remote(
            {"event_type": "grant_issued", "event_id": "E1"},
            fail_closed=True,
        )


def test_authoritative_remote_fail_closed_on_remote_error() -> None:
    remote = VerifiedRemoteSink("http://127.0.0.1:1/unreachable")
    delivering = DeliveringSink(
        [remote],
        mode=LedgerDeliveryMode.BEST_EFFORT,
        authoritative_remote=True,
    )
    with pytest.raises(LedgerDeliveryError):
        delivering.deliver_remote({"event_type": "grant_revoked", "event_id": "E2"})
