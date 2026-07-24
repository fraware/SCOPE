"""P0-H / WS10: REST privilege-escalation, cross-tenant, and full permission matrix."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from adapters.generic_rest.server import app
from scope.errors import ScopeValidationError
from scope.identity import VerifiedIdentity
from scope.rest_auth import (
    AuthenticatedPrincipal,
    bind_reviewer_to_principal,
    resolve_principal_from_request,
)

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "protocol_change_review"


@pytest.fixture
def client():
    from adapters.generic_rest import server

    server.reset_engine_cache()
    yield TestClient(app)
    server.reset_engine_cache()


def _load(name: str) -> dict:
    return json.loads((EX / name).read_text(encoding="utf-8"))


def _packet_payload() -> dict:
    return {
        "akta_record": _load("akta_record.json"),
        "akta_trigger": _load("review_trigger.json"),
    }


def _principal(
    *,
    caller_id: str = "alice",
    tenant_id: str = "tenant-a",
    permissions: list[str] | None = None,
    identity_source: str = "oidc_jwt",
) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        caller_id=caller_id,
        tenant_id=tenant_id,
        roles=["protocol_owner"],
        api_permissions=permissions if permissions is not None else ["*"],
        identity_source=identity_source,
        claims={"sub": caller_id, "tenant_id": tenant_id},
    )


def _install_principal(monkeypatch, principal: AuthenticatedPrincipal) -> None:
    monkeypatch.setattr(
        "adapters.generic_rest.server.resolve_principal_from_request",
        lambda **_kwargs: principal,
    )


# Full matrix: every non-health endpoint and its required permission.
ENDPOINT_MATRIX: list[tuple[str, str, str, dict[str, Any] | None]] = [
    ("POST", "/v0/packets", "packets:create", {"akta_record": {}, "akta_trigger": {}}),
    ("POST", "/v0/packets/validate", "packets:create", {"packet_id": "x"}),
    (
        "POST",
        "/v0/packets/render",
        "packets:create",
        {"packet": {"packet_id": "x"}, "format": "markdown"},
    ),
    (
        "POST",
        "/v0/decisions",
        "decisions:submit",
        {
            "packet": {"packet_id": "x"},
            "reviewer": {"reviewer_id": "alice", "role": "protocol_owner"},
            "decision": {"type": "approve", "rationale": "x"},
        },
    ),
    (
        "POST",
        "/v0/decisions/sign",
        "decisions:sign",
        {"artifact_type": "decision", "artifact": {"decision_id": "d", "decision_hash": "h"}},
    ),
    ("POST", "/v0/review-sessions", "sessions:create", {"packet": {"packet_id": "x"}}),
    ("GET", "/v0/review-sessions/sess-1", "sessions:create", None),
    (
        "POST",
        "/v0/review-sessions/sess-1/votes",
        "sessions:vote",
        {
            "packet": {"packet_id": "x"},
            "reviewer": {"reviewer_id": "alice", "role": "protocol_owner"},
            "decision": {"type": "approve", "rationale": "x"},
        },
    ),
    (
        "POST",
        "/v0/review-sessions/sess-1/grants",
        "grants:issue",
        {"packet": {"packet_id": "x"}, "decisions": []},
    ),
    (
        "POST",
        "/v0/grants",
        "grants:issue",
        {"packet": {"packet_id": "x"}, "decision": {"decision_id": "d"}},
    ),
    (
        "POST",
        "/v0/grants/check",
        "grants:check",
        {
            "grant_id": "g",
            "action": {"requested_tool": "t", "family": "protocol", "operation": "draft"},
        },
    ),
    (
        "POST",
        "/v0/admin/grants/verify",
        "grants:admin",
        {"grant": {"grant_id": "g"}, "requested_tool": "t"},
    ),
    ("POST", "/v0/grants/revoke", "grants:revoke", {"grant_id": "g", "reason": "test"}),
    ("GET", "/v0/grants/g1/status", "grants:check", None),
    (
        "POST",
        "/v0/grants/sign",
        "grants:issue",
        {"artifact_type": "grant", "artifact": {"grant_id": "g", "grant_hash": "h"}},
    ),
    (
        "POST",
        "/v0/verify",
        "verify:run",
        {"artifact": {}, "artifact_type": "decision", "public_key_id": "k"},
    ),
    ("GET", "/v0/quality", "verify:run", None),
    (
        "POST",
        "/v0/akta/review",
        "packets:create",
        {
            "akta_record": {},
            "akta_trigger": {},
            "grant_scope": "protocol_draft",
            "reviewer": {"reviewer_id": "alice", "role": "protocol_owner"},
            "decision_rationale": "x",
        },
    ),
    ("POST", "/v0/review-queue", "queues:write", {"packet": {"packet_id": "x"}}),
    ("GET", "/v0/review-queue", "queues:read", None),
    (
        "POST",
        "/v0/review-queue/q1/assign",
        "queues:write",
        {"reviewer": {"reviewer_id": "alice", "role": "protocol_owner"}},
    ),
    ("POST", "/v0/review-queue/q1/decide", "queues:write", {"decision_id": "d"}),
    ("POST", "/v0/review-queue/q1/grant", "queues:write", {"grant_id": "g"}),
    ("POST", "/v0/review-queue/q1/close", "queues:write", {"reason": "done"}),
    ("POST", "/v0/review-queue/q1/in-review", "queues:write", {}),
    ("POST", "/v0/review-queue/q1/needs-information", "queues:write", {"reason": "need"}),
    ("POST", "/v0/review-queue/q1/information-received", "queues:write", {}),
    ("POST", "/v0/review-queue/q1/reopen", "queues:write", {}),
    ("POST", "/v0/review-queue/q1/expire", "queues:write", {}),
    ("POST", "/v0/review-queue/q1/cancel", "queues:write", {"reason": "cancel"}),
    (
        "POST",
        "/v0/review-queue/q1/escalate",
        "queues:write",
        {"reviewer": {"reviewer_id": "alice", "role": "protocol_owner"}, "reason": "up"},
    ),
    ("POST", "/v0/review-queue/escalate", "queues:write", {}),
    ("GET", "/v0/keys", "keys:admin", None),
    ("POST", "/v0/keys/register", "keys:admin", {"reviewer_id": "r", "public_key_id": "k"}),
    ("POST", "/v0/keys/verify-registry", "keys:admin", {"decision": {}}),
    ("POST", "/v0/export/pf", "export:write", {"grant_id": "g", "authorization": {}}),
    ("POST", "/v0/export/pf/validate", "export:write", {"grant": {"grant_id": "g"}}),
    (
        "POST",
        "/v0/export/pcs",
        "export:write",
        {"packet": {}, "decision": {}, "grant": {}, "run_validation": False},
    ),
    (
        "POST",
        "/v0/export/pcs/validate",
        "export:write",
        {"packet": {}, "decision": {}, "grant": {}},
    ),
    (
        "POST",
        "/v0/ledger/violations",
        "ledger:write",
        {"grant_id": "g", "tool": "t", "reason": "x"},
    ),
    (
        "POST",
        "/v0/ledger/expiration",
        "ledger:write",
        {"grant_id": "g", "reason": "x"},
    ),
    ("POST", "/v0/identity/verify-token", "identity:verify", {"token": "x"}),
]


@pytest.mark.parametrize("method,path,permission,body", ENDPOINT_MATRIX)
def test_endpoint_denies_without_permission(
    client, monkeypatch, method, path, permission, body
):
    wrong = ["packets:create"] if permission != "packets:create" else ["grants:check"]
    _install_principal(monkeypatch, _principal(permissions=wrong))
    kwargs: dict[str, Any] = {}
    if body is not None:
        kwargs["json"] = body
    resp = client.request(method, path, **kwargs)
    assert resp.status_code == 403, (
        f"{method} {path} expected 403 for missing '{permission}', "
        f"got {resp.status_code}: {resp.text}"
    )


def test_cross_reviewer_impersonation_blocked_on_decision(client, monkeypatch):
    _install_principal(
        monkeypatch,
        _principal(
            caller_id="alice",
            permissions=["packets:create", "decisions:submit"],
            identity_source="oidc_jwt",
        ),
    )
    packet = client.post("/v0/packets", json=_packet_payload()).json()
    resp = client.post(
        "/v0/decisions",
        json={
            "packet": packet,
            "reviewer": {"reviewer_id": "bob-imposter", "role": "protocol_owner"},
            "decision": _load("decision.json"),
        },
    )
    assert resp.status_code in (400, 403, 422)
    assert "does not match" in resp.text.lower() or "reviewer" in resp.text.lower()


def test_cross_reviewer_impersonation_blocked_on_session_vote(client, monkeypatch):
    _install_principal(
        monkeypatch,
        _principal(
            caller_id="alice",
            permissions=["packets:create", "sessions:create", "sessions:vote"],
            identity_source="oidc_jwt",
        ),
    )
    packet = client.post("/v0/packets", json=_packet_payload()).json()
    session = client.post("/v0/review-sessions", json={"packet": packet}).json()
    resp = client.post(
        f"/v0/review-sessions/{session['session_id']}/votes",
        json={
            "packet": packet,
            "reviewer": {"reviewer_id": "eve", "role": "protocol_owner"},
            "decision": _load("decision.json"),
        },
    )
    assert resp.status_code in (400, 403, 422)
    assert "does not match" in resp.text.lower() or "reviewer" in resp.text.lower()


def test_jwt_without_tenant_fails_in_production(monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    monkeypatch.delenv("SCOPE_SINGLE_TENANT_ID", raising=False)
    monkeypatch.delenv("SCOPE_TENANT_ID", raising=False)

    def _fake_verify(token: str, *, policy_dir=None):
        return VerifiedIdentity(
            reviewer_id="alice",
            role="protocol_owner",
            claims={"sub": "alice"},
        )

    monkeypatch.setattr("scope.rest_auth.verify_token_from_env", _fake_verify)
    with pytest.raises(ScopeValidationError, match="JWT without tenant"):
        resolve_principal_from_request(authorization_header="Bearer fake.jwt.token")


def test_jwt_without_tenant_allowed_with_single_tenant_config(monkeypatch):
    monkeypatch.setenv("SCOPE_PRODUCTION_MODE", "true")
    monkeypatch.setenv("SCOPE_SINGLE_TENANT_ID", "lab-default")

    def _fake_verify(token: str, *, policy_dir=None):
        return VerifiedIdentity(
            reviewer_id="alice",
            role="protocol_owner",
            claims={"sub": "alice"},
        )

    monkeypatch.setattr("scope.rest_auth.verify_token_from_env", _fake_verify)
    principal = resolve_principal_from_request(authorization_header="Bearer fake.jwt.token")
    assert principal is not None
    assert principal.tenant_id == "lab-default"


def test_bind_reviewer_blocks_impersonation():
    principal = _principal(caller_id="alice", identity_source="oidc_jwt")
    with pytest.raises(ScopeValidationError, match="does not match"):
        bind_reviewer_to_principal(
            {"reviewer_id": "bob", "role": "protocol_owner"},
            principal,
            allow_service_delegation=False,
        )


def test_service_identity_may_delegate_reviewer(tmp_path):
    """Service substitution requires a signed delegation artifact (P1-15)."""
    from scope.hash import attach_hash
    from scope.signing import Ed25519Signer

    key = tmp_path / "deleg.pem"
    pub = tmp_path / "deleg.pub"
    Ed25519Signer.generate_keypair(key, pub)
    signer = Ed25519Signer(key)
    body = {
        "delegation_id": "dlg-1",
        "service_id": "scope-service",
        "reviewer_id": "bob",
        "status": "active",
        "public_key_path": str(pub),
    }
    hashed = attach_hash(body, "delegation_hash")
    hashed["signed_payload_hash"] = hashed["delegation_hash"]
    hashed["delegation_signature"] = signer.sign(hashed, "delegation_hash")

    principal = _principal(caller_id="scope-service", identity_source="service_identity")
    bound = bind_reviewer_to_principal(
        {
            "reviewer_id": "bob",
            "role": "protocol_owner",
            "service_delegation": hashed,
        },
        principal,
    )
    assert bound["reviewer_id"] == "bob"
    assert "credential_evidence" in bound
    assert bound.get("service_delegation_verified")


def test_cross_tenant_header_spoof_ignored(client, monkeypatch):
    """X-Scope-Tenant-Id must not override authenticated tenant."""
    captured: dict[str, Any] = {}

    def _capture_principal(**kwargs):
        p = _principal(tenant_id="tenant-a", permissions=["*"])
        captured["principal"] = p
        return p

    monkeypatch.setattr(
        "adapters.generic_rest.server.resolve_principal_from_request",
        _capture_principal,
    )
    resp = client.post(
        "/v0/packets",
        json=_packet_payload(),
        headers={
            "Authorization": "Bearer unused",
            "X-Scope-Tenant-Id": "tenant-evil",
            "X-Scope-Caller-Id": "evil-actor",
        },
    )
    assert resp.status_code == 200
    assert captured["principal"].tenant_id == "tenant-a"
    assert captured["principal"].caller_id == "alice"


def test_decision_sign_refuses_issuer_key_as_reviewer(client, monkeypatch, tmp_path):
    """Reviewer decisions must use registered reviewer keys, not SCOPE issuer key."""
    from scope.signing import Ed25519Signer

    issuer_key = tmp_path / "issuer.pem"
    issuer_pub = tmp_path / "issuer.pub"
    Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
    monkeypatch.setenv("SCOPE_ISSUER_SIGNING_KEY", str(issuer_key))
    monkeypatch.delenv("SCOPE_REVIEWER_SIGNING_KEY_MAP", raising=False)
    _install_principal(
        monkeypatch,
        _principal(caller_id="alice", permissions=["packets:create", "decisions:submit", "decisions:sign"]),
    )
    packet = client.post("/v0/packets", json=_packet_payload()).json()
    decision = client.post(
        "/v0/decisions",
        json={
            "packet": packet,
            "reviewer": {"reviewer_id": "alice", "role": "protocol_owner"},
            "decision": _load("decision.json"),
        },
    ).json()
    resp = client.post(
        "/v0/decisions/sign",
        json={"artifact": decision, "artifact_type": "decision"},
    )
    assert resp.status_code == 400
    assert "registered reviewer signing key" in resp.text.lower()
