"""Optional FastAPI REST server for SCOPE."""

from __future__ import annotations

import logging
import os
import tempfile
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel

from scope import ScopeEngine
from scope._version import __version__
from scope.config import is_production_mode
from scope.engine_factory import EngineFactory
from scope.errors import GrantValidationError, ScopeValidationError
from scope.render import render_html, render_markdown
from scope.rest_auth import (
    AuthenticatedPrincipal,
    credential_evidence_from_principal,
    production_rest_ready,
    require_permission,
    resolve_principal_from_request,
    reviewer_from_authenticated_principal,
)
from scope.schema_util import schemas_dir
from scope.signing import Ed25519PublicVerifier, Ed25519Signer

logger = logging.getLogger(__name__)

app = FastAPI(title="SCOPE REST API", version=__version__)
_engine_factory = EngineFactory()
_engine: ScopeEngine | None = None
_request_context: ContextVar[Request | None] = ContextVar("scope_request", default=None)


@app.on_event("startup")
def _enforce_production_rest_gates() -> None:
    if not is_production_mode():
        return
    ready, missing = production_rest_ready()
    if not ready:
        raise RuntimeError(
            "Production REST mode refused to start; missing: " + ", ".join(missing)
        )


def _require_auth(request: Request) -> AuthenticatedPrincipal:
    """Authenticate via verified credentials; ignore spoofable X-Scope-* identity headers."""
    try:
        principal = resolve_principal_from_request(
            authorization_header=request.headers.get("Authorization"),
            policy_dir=os.environ.get("SCOPE_POLICY_DIR"),
        )
    except ScopeValidationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    if principal is None:
        if is_production_mode():
            raise HTTPException(status_code=401, detail="Authentication required")
        # When a service API key is configured, anonymous access is disabled.
        if os.environ.get("SCOPE_API_KEY"):
            raise HTTPException(status_code=401, detail="Authentication required")
        if os.environ.get("SCOPE_REST_ALLOW_ANONYMOUS", "true").lower() in (
            "0",
            "false",
            "no",
        ):
            raise HTTPException(status_code=401, detail="Authentication required")
        principal = AuthenticatedPrincipal(
            caller_id="anonymous-dev",
            tenant_id=os.environ.get("SCOPE_TENANT_ID", "default"),
            roles=["dev"],
            api_permissions=["*"],
            identity_source="caller_json",
        )
    request.state.authenticated_tenant_id = principal.tenant_id
    request.state.caller_id = principal.caller_id
    return principal


def _perm(permission: str):
    """Compose auth + permission check for an endpoint."""

    def _dep(
        principal: AuthenticatedPrincipal = Depends(_require_auth),
    ) -> AuthenticatedPrincipal:
        try:
            require_permission(permission)(principal)
        except ScopeValidationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return principal

    return _dep


def get_engine(request: Request | None = None) -> ScopeEngine:
    global _engine
    active = request or _request_context.get()
    if active is not None:
        headers = dict(active.headers)
        tenant = getattr(active.state, "authenticated_tenant_id", None)
        if tenant:
            headers["X-Scope-Authenticated-Tenant-Id"] = str(tenant)
        return _engine_factory.from_headers(headers)
    if _engine is None:
        _engine = _engine_factory.default_engine()
    return _engine


def reset_engine_cache() -> None:
    """Clear cached engines (for tests)."""
    global _engine
    _engine = None
    _engine_factory.clear_cache()


@app.middleware("http")
async def _scope_request_context(request: Request, call_next):  # type: ignore[no-untyped-def]
    token = _request_context.set(request)
    try:
        response = await call_next(request)
        _audit_rest_request(request, response.status_code)
        return response
    finally:
        _request_context.reset(token)


def _audit_rest_request(request: Request, status_code: int) -> None:
    """Append REST API audit event to ledger when enabled."""
    if os.environ.get("SCOPE_REST_AUDIT", "true").lower() in ("0", "false", "no"):
        return
    if request.url.path in ("/docs", "/openapi.json", "/redoc", "/v0/health"):
        return
    try:
        engine = get_engine(request)
        caller = getattr(request.state, "caller_id", None) or "unknown"
        tenant = getattr(request.state, "authenticated_tenant_id", None)
        engine.ledger.append(
            "rest_api_audit",
            actor_id=str(caller),
            metadata={
                "method": request.method,
                "path": request.url.path,
                "status_code": status_code,
                "caller": caller,
                "tenant_id": tenant,
            },
        )
    except Exception:
        logger.debug("REST audit append failed", exc_info=True)


def _issuer_signer_from_env() -> Ed25519Signer | None:
    """Return server-configured issuer signer.

    Production requires a configured key. Development may omit signing so local
    REST flows remain usable without institutional key material.
    """
    key_path = os.environ.get("SCOPE_ISSUER_SIGNING_KEY") or os.environ.get("SCOPE_SIGNING_KEY")
    if not key_path:
        if is_production_mode():
            raise HTTPException(
                status_code=400,
                detail="Issuer signing key required via SCOPE_ISSUER_SIGNING_KEY",
            )
        return None
    return Ed25519Signer(key_path)


def _reviewer_signer_for_principal(principal: AuthenticatedPrincipal) -> Ed25519Signer:
    """Resolve the reviewer's registered signing key — never the SCOPE issuer key."""
    import json

    reviewer_id = principal.caller_id
    key_map_raw = os.environ.get("SCOPE_REVIEWER_SIGNING_KEY_MAP", "{}")
    try:
        key_map = json.loads(key_map_raw) if key_map_raw else {}
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=500, detail="Invalid SCOPE_REVIEWER_SIGNING_KEY_MAP"
        ) from exc
    if reviewer_id in key_map:
        return Ed25519Signer(key_map[reviewer_id])

    engine = get_engine()
    entry = engine.policy.reviewer_key_registry_entries.get(reviewer_id) or {}
    key_path = entry.get("signing_key_path")
    if key_path:
        resolved = Path(str(key_path))
        if not resolved.is_absolute():
            resolved = Path(engine.policy.policy_dir) / resolved
        if resolved.is_file():
            return Ed25519Signer(resolved)

    raise HTTPException(
        status_code=400,
        detail=(
            f"No registered reviewer signing key for '{reviewer_id}'. "
            "Configure policy/reviewer_key_registry.yaml signing_key_path or "
            "SCOPE_REVIEWER_SIGNING_KEY_MAP. Issuer keys must not sign reviewer decisions."
        ),
    )


def _attach_institutional_attestation(
    decision: dict[str, Any],
    issuer: Ed25519Signer,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    """Attach a separate institutional attestation without replacing reviewer signature."""
    from datetime import datetime, timezone

    from scope.hash import compute_hash

    result = dict(decision)
    attestation = {
        "type": "institutional_attestation",
        "decision_id": result.get("decision_id"),
        "decision_hash": result.get("decision_hash"),
        "principal_id": principal.caller_id,
        "tenant_id": principal.tenant_id,
        "identity_source": principal.identity_source,
        "attested_at": datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
    }
    attestation["attestation_hash"] = compute_hash(attestation)
    result["institutional_attestation"] = attestation
    result["institutional_attestation_key_id"] = issuer.public_key_ref()
    result["institutional_attestation_signature"] = issuer.sign(
        {"attestation_hash": attestation["attestation_hash"]}, "attestation_hash"
    )
    return result


def _bind_reviewer(
    principal: AuthenticatedPrincipal,
    claimed: dict[str, Any] | None,
) -> dict[str, Any]:
    # Dev anonymous principals have no verified identity — caller JSON is the source.
    if principal.identity_source == "caller_json":
        return dict(claimed or {})
    # Service identities may substitute reviewer_id only with a signed delegation
    # artifact on the request (never via environment flag alone).
    claimed_fields = dict(claimed or {})
    return reviewer_from_authenticated_principal(
        principal,
        claimed_fields=claimed_fields,
        allow_service_delegation=False,
        service_delegation=claimed_fields.get("service_delegation"),
    )


class PacketCreateRequest(BaseModel):
    akta_record: dict[str, Any]
    akta_trigger: dict[str, Any]
    vsa_report: dict[str, Any] | None = None
    review_mode: str | None = None


class PacketRenderRequest(BaseModel):
    packet: dict[str, Any]
    format: Literal["markdown", "html"] = "markdown"


class DecisionRequest(BaseModel):
    packet: dict[str, Any]
    reviewer: dict[str, Any]
    decision: dict[str, Any]


class SignRequest(BaseModel):
    """Sign only validated internal decision/grant objects (no arbitrary key paths)."""

    artifact: dict[str, Any]
    artifact_type: Literal["decision", "grant"] = "decision"
    attach_institutional_attestation: bool = False


class VerifyRequest(BaseModel):
    artifact: dict[str, Any]
    artifact_type: Literal["decision", "grant"]
    public_key_id: str | None = None


class GrantIssueRequest(BaseModel):
    packet: dict[str, Any]
    decision: dict[str, Any]


class GrantCheckRequest(BaseModel):
    """Runtime check by grant_id + RuntimeActionContext (WS10)."""

    grant_id: str
    action: dict[str, Any]
    consume: bool = False
    idempotency_key: str | None = None


class AdminGrantVerifyRequest(BaseModel):
    """Admin-only: verify an external grant dict (not the runtime path)."""

    grant: dict[str, Any]
    requested_tool: str
    context: dict[str, Any] | None = None


class GrantRevokeRequest(BaseModel):
    grant_id: str
    reason: str = "Manual revocation"
    reviewer_withdrawal: bool = False


class ReviewSessionCreateRequest(BaseModel):
    packet: dict[str, Any]
    quorum_policy: dict[str, Any] | None = None


class ReviewSessionVoteRequest(BaseModel):
    packet: dict[str, Any]
    reviewer: dict[str, Any]
    decision: dict[str, Any]
    replace_vote: bool = False


class ReviewSessionGrantRequest(BaseModel):
    packet: dict[str, Any]
    decisions: list[dict[str, Any]]


class PcsExportRequest(BaseModel):
    packet: dict[str, Any]
    decision: dict[str, Any]
    grant: dict[str, Any]
    run_validation: bool = False


class ReviewQueueCreateRequest(BaseModel):
    packet: dict[str, Any]
    sla_hours: int = 72
    queue_id: str | None = None
    auto_assign: bool = False


class LedgerViolationRequest(BaseModel):
    grant_id: str
    tool: str
    reason: str


class LedgerExpirationRequest(BaseModel):
    grant_id: str
    reason: str
    packet_id: str | None = None


class IdentityVerifyRequest(BaseModel):
    token: str


class ReviewQueueAssignRequest(BaseModel):
    reviewer: dict[str, Any]


class ReviewQueueDecideRequest(BaseModel):
    decision_id: str


class ReviewQueueGrantRequest(BaseModel):
    grant_id: str


class ReviewQueueCloseRequest(BaseModel):
    reason: str = ""


class ReviewQueueNeedsInformationRequest(BaseModel):
    reason: str = ""


class ReviewQueueCancelRequest(BaseModel):
    reason: str = ""


class ReviewQueueEscalateEntryRequest(BaseModel):
    reviewer: dict[str, Any] | None = None
    reason: str = ""
    actor_id: str | None = None


class KeyRegisterRequest(BaseModel):
    reviewer_id: str
    public_key_id: str


class KeyVerifyRegistryRequest(BaseModel):
    decision: dict[str, Any]


class AktaReviewRequest(BaseModel):
    akta_record: dict[str, Any]
    akta_trigger: dict[str, Any]
    grant_scope: str
    reviewer: dict[str, Any]
    decision_rationale: str
    artifact_store_id: str | None = None
    signing_key_id: str | None = None
    signing_provider: str | None = None
    reviewer_id: str | None = None
    identity_token: str | None = None
    queue_id: str | None = None
    session_mode: bool = False
    session_complete: bool = False
    votes: list[dict[str, Any]] | None = None


def _http_error(exc: Exception) -> HTTPException:
    if isinstance(exc, (ScopeValidationError, GrantValidationError)):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc))
    return HTTPException(status_code=400, detail=str(exc))


@app.exception_handler(ScopeValidationError)
async def _scope_validation_handler(_request: Request, exc: ScopeValidationError) -> HTTPException:
    raise _http_error(exc)


@app.exception_handler(GrantValidationError)
async def _grant_validation_handler(_request: Request, exc: GrantValidationError) -> HTTPException:
    raise _http_error(exc)


@app.get("/v0/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.post("/v0/packets", dependencies=[Depends(_perm("packets:create"))])
def create_packet(req: PacketCreateRequest) -> dict[str, Any]:
    return get_engine().create_packet(
        req.akta_record,
        req.akta_trigger,
        vsa_report=req.vsa_report,
        review_mode=req.review_mode,
    )


@app.post("/v0/packets/validate", dependencies=[Depends(_perm("packets:create"))])
def validate_packet(packet: dict[str, Any]) -> dict[str, str]:
    get_engine().validate_packet(packet)
    return {"status": "valid"}


@app.post("/v0/packets/render", dependencies=[Depends(_perm("packets:create"))])
def render_packet(req: PacketRenderRequest) -> dict[str, str]:
    engine = get_engine()
    content = (
        render_html(req.packet, engine.policy)
        if req.format == "html"
        else render_markdown(req.packet, engine.policy)
    )
    return {"format": req.format, "content": content}


@app.post("/v0/decisions", dependencies=[Depends(_perm("decisions:submit"))])
def submit_decision(
    req: DecisionRequest,
    principal: AuthenticatedPrincipal = Depends(_perm("decisions:submit")),
) -> dict[str, Any]:
    try:
        reviewer = _bind_reviewer(principal, req.reviewer)
        evidence = credential_evidence_from_principal(principal)
        return get_engine().submit_decision(
            req.packet,
            reviewer,
            req.decision,
            authenticated_principal=principal,
            credential_evidence=evidence,
        )
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/decisions/sign", dependencies=[Depends(_perm("decisions:sign"))])
def sign_decision(
    req: SignRequest,
    principal: AuthenticatedPrincipal = Depends(_perm("decisions:sign")),
) -> dict[str, Any]:
    """Sign a validated decision with the reviewer's registered key (never issuer key)."""
    try:
        if req.artifact_type != "decision" or "decision_id" not in req.artifact:
            raise HTTPException(
                status_code=400,
                detail="Only decision artifacts may be signed here",
            )
        if "decision_hash" not in req.artifact:
            raise HTTPException(status_code=400, detail="decision_hash required")
        artifact_reviewer = (req.artifact.get("reviewer") or {}).get("reviewer_id")
        if artifact_reviewer and str(artifact_reviewer) != principal.caller_id:
            if principal.identity_source != "service_identity":
                raise HTTPException(
                    status_code=403,
                    detail="Cannot sign a decision for another reviewer",
                )
        signer = _reviewer_signer_for_principal(principal)
        engine = get_engine()
        engine.validate_decision(req.artifact)
        signed = engine.sign_decision(req.artifact, signer)
        if req.attach_institutional_attestation:
            issuer = _issuer_signer_from_env()
            if issuer is None:
                raise HTTPException(
                    status_code=400,
                    detail="Institutional attestation requires SCOPE_ISSUER_SIGNING_KEY",
                )
            # Refuse to reuse the same key material for reviewer + issuer roles.
            if issuer.public_key_ref() == signer.public_key_ref():
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "Issuer key must not equal reviewer key; "
                        "configure distinct SCOPE_ISSUER_SIGNING_KEY"
                    ),
                )
            signed = _attach_institutional_attestation(signed, issuer, principal)
        engine.ledger.append(
            "decision_signed",
            actor_id=principal.caller_id,
            decision_id=signed.get("decision_id"),
            metadata={
                "tenant_id": principal.tenant_id,
                "reviewer_key_id": signer.public_key_ref(),
                "institutional_attestation": bool(
                    signed.get("institutional_attestation_signature")
                ),
            },
        )
        return signed
    except HTTPException:
        raise
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/review-sessions", dependencies=[Depends(_perm("sessions:create"))])
def create_review_session(req: ReviewSessionCreateRequest) -> dict[str, Any]:
    session = get_engine().create_review_session(req.packet, quorum_policy=req.quorum_policy)
    return session.to_artifact()


@app.get("/v0/review-sessions/{session_id}", dependencies=[Depends(_perm("sessions:create"))])
def get_review_session(session_id: str) -> dict[str, Any]:
    try:
        return get_engine().session_status(session_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/v0/review-sessions/{session_id}/votes", dependencies=[Depends(_perm("sessions:vote"))])
def submit_review_vote(
    session_id: str,
    req: ReviewSessionVoteRequest,
    principal: AuthenticatedPrincipal = Depends(_perm("sessions:vote")),
) -> dict[str, Any]:
    try:
        reviewer = _bind_reviewer(principal, req.reviewer)
        evidence = credential_evidence_from_principal(principal)
        session = get_engine().get_review_session(session_id, req.packet)
        decision = get_engine().submit_session_decision(
            session,
            req.packet,
            reviewer,
            req.decision,
            replace_vote=req.replace_vote,
            authenticated_principal=principal,
            credential_evidence=evidence,
        )
        return {"decision": decision, "session": session.to_artifact()}
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/review-sessions/{session_id}/grants", dependencies=[Depends(_perm("grants:issue"))])
def issue_grant_from_session(session_id: str, req: ReviewSessionGrantRequest) -> dict[str, Any]:
    try:
        session = get_engine().get_review_session(session_id, req.packet)
        signer = _issuer_signer_from_env()
        return get_engine().issue_grant_from_session(
            session, req.packet, req.decisions, issuer_signer=signer
        )
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/grants", dependencies=[Depends(_perm("grants:issue"))])
def issue_grant(req: GrantIssueRequest) -> dict[str, Any]:
    """Issue an issuer-signed grant. Issuer key comes from server config only."""
    try:
        signer = _issuer_signer_from_env()
        return get_engine().issue_grant(
            req.packet, req.decision, issuer_signer=signer
        )
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/grants/check", dependencies=[Depends(_perm("grants:check"))])
def check_grant(req: GrantCheckRequest) -> dict[str, Any]:
    """
    Preflight authorize by grant_id + RuntimeActionContext (ledger-bound).

    ``consume=true`` is rejected in SCOPE 2.2 — use POST /v0/grants/authorize-and-consume.
    """
    try:
        engine = get_engine()
        action = dict(req.action)
        if "requested_tool" not in action:
            raise HTTPException(status_code=400, detail="action.requested_tool required")
        if req.consume:
            raise HTTPException(
                status_code=400,
                detail=(
                    "consume=true is removed from POST /v0/grants/check; "
                    "use POST /v0/grants/preflight or POST /v0/grants/authorize-and-consume"
                ),
            )
        result = engine.preflight_authorize(req.grant_id, action)
        return result.to_dict() if hasattr(result, "to_dict") else dict(result)
    except HTTPException:
        raise
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/grants/preflight", dependencies=[Depends(_perm("grants:check"))])
def preflight_grant(req: GrantCheckRequest) -> dict[str, Any]:
    """Non-consuming containment check."""
    try:
        action = dict(req.action)
        if "requested_tool" not in action:
            raise HTTPException(status_code=400, detail="action.requested_tool required")
        result = get_engine().preflight_authorize(req.grant_id, action)
        return result.to_dict() if hasattr(result, "to_dict") else dict(result)
    except HTTPException:
        raise
    except Exception as exc:
        raise _http_error(exc) from exc


class GrantConsumeRequest(BaseModel):
    grant_id: str
    action: dict[str, Any]
    idempotency_key: str


@app.post(
    "/v0/grants/authorize-and-consume",
    dependencies=[Depends(_perm("grants:check"))],
)
def authorize_and_consume_grant(req: GrantConsumeRequest) -> dict[str, Any]:
    """Authorize and atomically consume one grant use."""
    try:
        action = dict(req.action)
        if "requested_tool" not in action:
            raise HTTPException(status_code=400, detail="action.requested_tool required")
        if not req.idempotency_key or not str(req.idempotency_key).strip():
            raise HTTPException(status_code=400, detail="idempotency_key required")
        result = get_engine().authorize_and_consume(
            req.grant_id, action, req.idempotency_key
        )
        return result.to_dict() if hasattr(result, "to_dict") else dict(result)
    except HTTPException:
        raise
    except Exception as exc:
        raise _http_error(exc) from exc


@app.get("/v0/grants/{grant_id}/status", dependencies=[Depends(_perm("grants:check"))])
def grant_status(grant_id: str) -> dict[str, Any]:
    return get_engine().grant_status(grant_id)


@app.get(
    "/v0/grants/{grant_id}/status-attestation",
    dependencies=[Depends(_perm("grants:check"))],
)
def grant_status_attestation(
    grant_id: str,
    audience: str | None = None,
) -> dict[str, Any]:
    try:
        signer = _issuer_signer_from_env()
        return get_engine().issue_grant_status_attestation(
            grant_id, signer=signer, audience=audience
        )
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/admin/grants/verify", dependencies=[Depends(_perm("grants:admin"))])
def admin_verify_external_grant(req: AdminGrantVerifyRequest) -> dict[str, Any]:
    """Admin-only verification of a raw external grant dict (not runtime enforcement)."""
    return get_engine().check_grant_detailed(req.grant, req.requested_tool, req.context)


@app.post("/v0/grants/revoke", dependencies=[Depends(_perm("grants:revoke"))])
def revoke_grant(req: GrantRevokeRequest) -> dict[str, Any]:
    return get_engine().revoke_grant(
        req.grant_id,
        reason=req.reason,
        reviewer_withdrawal=req.reviewer_withdrawal,
    )


@app.post("/v0/grants/sign", dependencies=[Depends(_perm("grants:issue"))])
def sign_grant(
    req: SignRequest,
    principal: AuthenticatedPrincipal = Depends(_perm("grants:issue")),
) -> dict[str, Any]:
    """Deprecated: POST /grants already issuer-signs. Kept for transitional clients."""
    try:
        if req.artifact_type != "grant" and "grant_id" not in req.artifact:
            raise HTTPException(
                status_code=400,
                detail="Only grant artifacts may be signed here",
            )
        if "grant_hash" not in req.artifact:
            raise HTTPException(status_code=400, detail="grant_hash required")
        signer = _issuer_signer_from_env()
        engine = get_engine()
        signed = engine.sign_grant(req.artifact, signer)
        engine.ledger.append(
            "grant_signed",
            actor_id=principal.caller_id,
            grant_id=signed.get("grant_id"),
            metadata={"tenant_id": principal.tenant_id},
        )
        return signed
    except HTTPException:
        raise
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/verify", dependencies=[Depends(_perm("verify:run"))])
def verify_artifact(req: VerifyRequest) -> dict[str, bool]:
    try:
        engine = get_engine()
        key_id = req.public_key_id
        if not key_id:
            raise HTTPException(status_code=400, detail="public_key_id required")
        # Resolve key ID against server-controlled registry / env map (no arbitrary paths)
        key_map_raw = os.environ.get("SCOPE_PUBLIC_KEY_MAP", "{}")
        import json

        key_map = json.loads(key_map_raw) if key_map_raw else {}
        public_key_path = key_map.get(key_id) or os.environ.get("SCOPE_VERIFY_PUBLIC_KEY")
        if not public_key_path:
            raise HTTPException(status_code=400, detail=f"Unknown public_key_id: {key_id}")
        verifier = Ed25519PublicVerifier(public_key_path)
        ok = (
            engine.verify_decision(req.artifact, verifier)
            if req.artifact_type == "decision"
            else engine.verify_grant(req.artifact, verifier)
        )
        return {"valid": ok}
    except HTTPException:
        raise
    except Exception as exc:
        raise _http_error(exc) from exc


@app.get("/v0/quality", dependencies=[Depends(_perm("verify:run"))])
def quality() -> dict[str, Any]:
    return get_engine().quality_report()


@app.post("/v0/akta/review", dependencies=[Depends(_perm("packets:create"))])
def akta_review(req: AktaReviewRequest) -> dict[str, Any]:
    from scope.akta_review import run_akta_review

    try:
        store_root = Path(
            os.environ.get("SCOPE_ARTIFACT_STORE_ROOT")
            or tempfile.mkdtemp(prefix="scope-artifacts-")
        )
        # Server-controlled store IDs only — reject path traversal / absolute paths.
        store_id = req.artifact_store_id or "akta-review"
        if (
            "/" in store_id
            or "\\" in store_id
            or ".." in store_id
            or store_id.startswith((".", "~"))
        ):
            raise HTTPException(
                status_code=400,
                detail="artifact_store_id must be a sanitized server-controlled identifier",
            )
        out_dir = store_root / store_id
        out_dir.mkdir(parents=True, exist_ok=True)
        import json

        key_map = json.loads(os.environ.get("SCOPE_SIGNING_KEY_MAP", "{}") or "{}")
        signing_key = None
        if req.signing_key_id:
            signing_key = key_map.get(req.signing_key_id)
            if not signing_key:
                raise HTTPException(
                    status_code=400, detail=f"Unknown signing_key_id: {req.signing_key_id}"
                )
        summary = run_akta_review(
            get_engine(),
            akta_record=req.akta_record,
            akta_trigger=req.akta_trigger,
            grant_scope=req.grant_scope,
            reviewer=req.reviewer,
            decision_rationale=req.decision_rationale,
            out_dir=str(out_dir),
            signing_key=signing_key,
            signing_provider=req.signing_provider,
            reviewer_id=req.reviewer_id,
            identity_token=req.identity_token,
            queue_dir=None,
            session_mode=req.session_mode,
            session_complete=req.session_complete,
            votes=req.votes,
        )
        return summary
    except HTTPException:
        raise
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/review-queue", dependencies=[Depends(_perm("queues:write"))])
def create_review_queue(req: ReviewQueueCreateRequest) -> dict[str, Any]:
    engine = get_engine()
    entry = engine.create_review_queue(
        req.packet,
        queue_dir=None,
        sla_hours=req.sla_hours,
        auto_assign=req.auto_assign,
    )
    return entry.status_summary()


@app.get("/v0/review-queue", dependencies=[Depends(_perm("queues:read"))])
def list_review_queue() -> dict[str, Any]:
    # queue_dir query params removed — resolve via server-controlled storage only.
    return get_engine().review_queue_status(queue_dir=None)


def _find_queue_path(queue_id: str) -> Path:
    from scope.errors import ScopeValidationError
    from scope.review_queue import ReviewQueue, list_queue_files

    engine = get_engine()
    try:
        effective = engine.effective_queue_dir(None)
    except ScopeValidationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    for path in list_queue_files(effective):
        entry = ReviewQueue.load(path)
        if entry.queue_id == queue_id:
            return path
    raise HTTPException(status_code=404, detail=f"Queue {queue_id} not found")


@app.post("/v0/review-queue/{queue_id}/assign", dependencies=[Depends(_perm("queues:write"))])
def assign_review_queue(
    queue_id: str,
    req: ReviewQueueAssignRequest,
    principal: AuthenticatedPrincipal = Depends(_perm("queues:write")),
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    reviewer = _bind_reviewer(principal, req.reviewer)
    get_engine().assign_review_queue(path, reviewer)
    return ReviewQueue.load(path).status_summary()


@app.post("/v0/review-queue/{queue_id}/decide", dependencies=[Depends(_perm("queues:write"))])
def decide_review_queue(
    queue_id: str,
    req: ReviewQueueDecideRequest,
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    get_engine().decide_review_queue(path, req.decision_id)
    return ReviewQueue.load(path).status_summary()


@app.post("/v0/review-queue/{queue_id}/grant", dependencies=[Depends(_perm("queues:write"))])
def grant_review_queue(
    queue_id: str,
    req: ReviewQueueGrantRequest,
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    get_engine().grant_review_queue(path, req.grant_id)
    return ReviewQueue.load(path).status_summary()


@app.post("/v0/review-queue/{queue_id}/close", dependencies=[Depends(_perm("queues:write"))])
def close_review_queue(
    queue_id: str,
    req: ReviewQueueCloseRequest,
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    get_engine().close_review_queue(path, reason=req.reason)
    return ReviewQueue.load(path).status_summary()


@app.post("/v0/review-queue/{queue_id}/in-review", dependencies=[Depends(_perm("queues:write"))])
def in_review_review_queue(
    queue_id: str,
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    get_engine().in_review_review_queue(path)
    return ReviewQueue.load(path).status_summary()


@app.post(
    "/v0/review-queue/{queue_id}/needs-information",
    dependencies=[Depends(_perm("queues:write"))],
)
def needs_information_review_queue(
    queue_id: str,
    req: ReviewQueueNeedsInformationRequest,
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    get_engine().needs_information_review_queue(path, reason=req.reason)
    return ReviewQueue.load(path).status_summary()


@app.post(
    "/v0/review-queue/{queue_id}/information-received",
    dependencies=[Depends(_perm("queues:write"))],
)
def information_received_review_queue(
    queue_id: str,
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    get_engine().information_received_review_queue(path)
    return ReviewQueue.load(path).status_summary()


@app.post("/v0/review-queue/{queue_id}/reopen", dependencies=[Depends(_perm("queues:write"))])
def reopen_review_queue(
    queue_id: str,
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    get_engine().reopen_review_queue(path)
    return ReviewQueue.load(path).status_summary()


@app.post("/v0/review-queue/{queue_id}/expire", dependencies=[Depends(_perm("queues:write"))])
def expire_review_queue(
    queue_id: str,
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    get_engine().expire_review_queue(path)
    return ReviewQueue.load(path).status_summary()


@app.post("/v0/review-queue/{queue_id}/cancel", dependencies=[Depends(_perm("queues:write"))])
def cancel_review_queue(
    queue_id: str,
    req: ReviewQueueCancelRequest,
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    get_engine().cancel_review_queue(path, reason=req.reason)
    return ReviewQueue.load(path).status_summary()


@app.post("/v0/review-queue/{queue_id}/escalate", dependencies=[Depends(_perm("queues:write"))])
def escalate_review_queue_entry(
    queue_id: str,
    req: ReviewQueueEscalateEntryRequest,
    principal: AuthenticatedPrincipal = Depends(_perm("queues:write")),
) -> dict[str, Any]:
    from scope.review_queue import ReviewQueue

    path = _find_queue_path(queue_id)
    reviewer = _bind_reviewer(principal, req.reviewer) if req.reviewer else None
    get_engine().escalate_review_queue_entry(
        path,
        reviewer,
        reason=req.reason,
        actor_id=principal.caller_id,
    )
    return ReviewQueue.load(path).status_summary()


def _policy_dir() -> Path:
    return Path(get_engine().policy.policy_dir)


@app.get("/v0/keys", dependencies=[Depends(_perm("keys:admin"))])
def list_keys() -> dict[str, Any]:
    from scope.key_registry import verify_registry_integrity

    return verify_registry_integrity(_policy_dir())


@app.post("/v0/keys/register", dependencies=[Depends(_perm("keys:admin"))])
def register_key(req: KeyRegisterRequest) -> dict[str, Any]:
    from scope.key_registry import register_reviewer_key

    try:
        key_map_raw = os.environ.get("SCOPE_PUBLIC_KEY_MAP", "{}")
        import json

        key_map = json.loads(key_map_raw) if key_map_raw else {}
        public_key_path = key_map.get(req.public_key_id)
        if not public_key_path:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown public_key_id: {req.public_key_id}",
            )
        result = register_reviewer_key(
            _policy_dir(),
            req.reviewer_id,
            public_key_path,
        )
        global _engine
        _engine = None
        return result
    except HTTPException:
        raise
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/keys/verify-registry", dependencies=[Depends(_perm("keys:admin"))])
def verify_key_registry(req: KeyVerifyRegistryRequest) -> dict[str, Any]:
    from scope.key_registry import verify_decision_against_registry

    try:
        return verify_decision_against_registry(req.decision, _policy_dir())
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/v0/export/pf", dependencies=[Depends(_perm("export:write"))])
def export_pf(grant: dict[str, Any]) -> dict[str, Any]:
    from adapters.pf_core.export_obligation import export_pf_obligation

    return export_pf_obligation(grant)


@app.post("/v0/export/pf/validate", dependencies=[Depends(_perm("export:write"))])
def validate_pf_export_endpoint(body: dict[str, Any]) -> dict[str, str]:
    from adapters.pf_core.export_obligation import export_pf_obligation, validate_pf_export

    grant = body["grant"]
    obligation = body.get("obligation") or export_pf_obligation(grant)
    schema = schemas_dir() / "pf_scope_obligation.schema.json"
    validate_pf_export(obligation, grant, schema if schema.exists() else None)
    return {"status": "valid"}


@app.post("/v0/export/pcs", dependencies=[Depends(_perm("export:write"))])
def export_pcs(req: PcsExportRequest) -> dict[str, str]:
    from adapters.pcs.export_artifact import export_pcs_artifact, validate_pcs_export

    engine = get_engine()
    tmp = Path(tempfile.mkdtemp(prefix="scope_pcs_"))
    export_pcs_artifact(
        req.packet,
        req.decision,
        req.grant,
        tmp,
        ledger_events=engine.ledger.events(),
        quality_warnings=engine.quality_report().get("warnings", []),
        registry_version=engine.policy.reviewer_key_registry_version,
        registry_hash=engine.policy.reviewer_key_registry_hash,
    )
    if req.run_validation:
        schema = schemas_dir() / "pcs_scope_artifact.schema.json"
        validate_pcs_export(tmp, schema if schema.exists() else None)
    return {"path": str(tmp), "validated": str(req.run_validation).lower()}


@app.post("/v0/export/pcs/validate", dependencies=[Depends(_perm("export:write"))])
def validate_pcs_export_endpoint(body: dict[str, Any]) -> dict[str, str]:
    from adapters.pcs.export_artifact import export_pcs_artifact, validate_pcs_export

    engine = get_engine()
    tmp = Path(tempfile.mkdtemp(prefix="scope_pcs_validate_"))
    export_pcs_artifact(
        body["packet"],
        body["decision"],
        body["grant"],
        tmp,
        ledger_events=engine.ledger.events(),
        quality_warnings=engine.quality_report().get("warnings", []),
        registry_version=engine.policy.reviewer_key_registry_version,
        registry_hash=engine.policy.reviewer_key_registry_hash,
    )
    schema = schemas_dir() / "pcs_scope_artifact.schema.json"
    validate_pcs_export(tmp, schema if schema.exists() else None)
    return {"status": "valid", "path": str(tmp)}


@app.post("/v0/ledger/violations", dependencies=[Depends(_perm("ledger:write"))])
def record_ledger_violation(req: LedgerViolationRequest) -> dict[str, Any]:
    return get_engine().record_runtime_violation(
        req.grant_id, tool=req.tool, reason=req.reason
    )


@app.post("/v0/ledger/expiration", dependencies=[Depends(_perm("ledger:write"))])
def record_ledger_expiration(req: LedgerExpirationRequest) -> dict[str, Any]:
    return get_engine().record_grant_expiration(
        req.grant_id, reason=req.reason, packet_id=req.packet_id
    )


@app.post("/v0/identity/verify-token", dependencies=[Depends(_perm("identity:verify"))])
def verify_identity_token(req: IdentityVerifyRequest) -> dict[str, Any]:
    from scope.identity import verify_token_from_env

    identity = verify_token_from_env(req.token, policy_dir=_policy_dir())
    return {
        "reviewer_id": identity.reviewer_id,
        "role": identity.role,
    }


@app.post("/v0/review-queue/escalate", dependencies=[Depends(_perm("queues:write"))])
def escalate_review_queue(
    dry_run: bool = False,
) -> list[dict[str, Any]]:
    return get_engine().escalate_review_queues(queue_dir=None, dry_run=dry_run)
