"""Scoped Scientific Authorization Protocol (SCOPE) 2.2."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, cast

from scope._version import __version__
from scope.decisions import DecisionEngine
from scope.grants import GrantEngine
from scope.ledger import ScopeLedger
from scope.packets import PacketBuilder
from scope.policy import PolicyStore
from scope.postgres_ledger import PostgresScopeLedger, is_postgres_dsn
from scope.quality import analyze_ledger, emit_quality_warning, is_weak_evidence
from scope.review_assignment import resolve_review_assignment
from scope.review_auto_assign import auto_assign as resolve_auto_assign
from scope.review_queue import ReviewQueue, aggregate_queue_status, queue_metrics
from scope.review_session import ReviewSession
from scope.schema_util import load_schema
from scope.session_store import MemorySessionStore, SessionStore, create_session_store
from scope.signing import (
    Ed25519PublicVerifier,
    Ed25519Signer,
    Signer,
    Verifier,
    attach_signature,
    verify_artifact_signature,
)
from scope.sqlite_ledger import SqliteScopeLedger

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_POLICY_DIR = _PACKAGE_ROOT / "policy"


def _build_ledger(
    ledger_path: str | Path | None,
    *,
    tenant_id: str | None = None,
    ledger: ScopeLedger | SqliteScopeLedger | PostgresScopeLedger | None = None,
) -> ScopeLedger | SqliteScopeLedger | PostgresScopeLedger:
    """Select JSONL, SQLite, or PostgreSQL ledger from path/env."""
    if ledger is not None:
        return ledger
    from scope.config import ledger_database_url

    backend = os.environ.get("SCOPE_LEDGER_BACKEND", "").lower()
    db_url = ledger_database_url()
    if backend in ("postgres", "postgresql") or is_postgres_dsn(db_url):
        return PostgresScopeLedger(db_url, tenant_id=tenant_id or "default")
    path = Path(ledger_path) if ledger_path else None
    if backend in ("sqlite", "sql", "transactional") or (
        path and path.suffix in (".db", ".sqlite", ".sqlite3")
    ):
        if path is None:
            path = Path(os.environ.get("SCOPE_LEDGER_SQLITE_PATH", ".scope/ledger.sqlite"))
        return SqliteScopeLedger(path, tenant_id=tenant_id or "default")
    return ScopeLedger(ledger_path)


class ScopeEngine:
    """Main SCOPE workflow engine."""

    def __init__(
        self,
        policy: PolicyStore,
        *,
        ledger_path: str | Path | None = None,
        ledger: ScopeLedger | SqliteScopeLedger | PostgresScopeLedger | None = None,
        session_store: SessionStore | None = None,
        tenant_id: str | None = None,
        authorization_manifest: dict[str, Any] | None = None,
        institutional_identity_resolver: Any | None = None,
        issuer_verifier: Verifier | None = None,
        manifest_verifier: Verifier | None = None,
        require_production_deps: bool | None = None,
    ) -> None:
        from scope.config import is_production_mode
        from scope.errors import ScopeValidationError

        self.policy = policy
        self._tenant_id = tenant_id
        self.ledger = _build_ledger(ledger_path, tenant_id=tenant_id, ledger=ledger)
        self._session_store = session_store or MemorySessionStore()
        self._packet_builder = PacketBuilder(
            policy, schema=load_schema("scope_packet.schema.json")
        )
        self._decision_engine = DecisionEngine(
            policy, schema=load_schema("scope_decision.schema.json")
        )
        self._grant_engine = GrantEngine(policy, schema=load_schema("scope_grant.schema.json"))
        self._packet_created_at: dict[str, str] = {}
        self.authorization_manifest = authorization_manifest
        self._issuer_verifier = issuer_verifier
        self._manifest_verifier = manifest_verifier
        if institutional_identity_resolver is not None:
            self.institutional_identity_resolver = institutional_identity_resolver
        else:
            from scope.institutional_identity import default_identity_resolver

            self.institutional_identity_resolver = default_identity_resolver(
                policy.policy_dir,
                tenant_id=tenant_id,
            )
        if authorization_manifest is not None:
            self.authorization_manifest_hash = str(
                authorization_manifest.get("manifest_hash") or ""
            )
            self.authorization_manifest_key_id = authorization_manifest.get(
                "manifest_signature_key_id"
            )
        else:
            self.authorization_manifest_hash = None
            self.authorization_manifest_key_id = None

        production = (
            is_production_mode()
            if require_production_deps is None
            else require_production_deps
        )
        if production:
            from scope.config import allow_sqlite_ledger_in_production

            missing: list[str] = []
            if self._issuer_verifier is None:
                missing.append("issuer_verifier")
            if self._manifest_verifier is None and authorization_manifest is None:
                missing.append("manifest_verifier (or authorization_manifest)")
            if isinstance(self.ledger, PostgresScopeLedger):
                pass
            elif isinstance(self.ledger, SqliteScopeLedger):
                if not allow_sqlite_ledger_in_production():
                    missing.append(
                        "ledger (PostgresScopeLedger required in production; "
                        "set SCOPE_ALLOW_SQLITE_LEDGER_IN_PRODUCTION=1 to override)"
                    )
            else:
                missing.append("ledger (PostgresScopeLedger or SqliteScopeLedger)")
            if self.institutional_identity_resolver is None:
                missing.append("institutional_identity_resolver")
            if missing:
                raise ScopeValidationError(
                    "Production ScopeEngine requires explicit dependencies: "
                    + ", ".join(missing)
                )

    @classmethod
    def from_policy_dir(
        cls,
        policy_dir: str | Path | None = None,
        *,
        ledger_path: str | Path | None = None,
        ledger: ScopeLedger | SqliteScopeLedger | PostgresScopeLedger | None = None,
        session_store: SessionStore | None = None,
        tenant_id: str | None = None,
        stored_manifest_path: str | Path | None = None,
        manifest_public_key_path: str | Path | None = None,
        require_manifest_signature: bool | None = None,
        institutional_identity_resolver: Any | None = None,
        issuer_verifier: Verifier | None = None,
        manifest_verifier: Verifier | None = None,
        require_production_deps: bool | None = None,
    ) -> ScopeEngine:
        import os

        from scope.config import (
            resolve_issuer_verifier_from_env,
            resolve_manifest_verifier_from_env,
        )
        from scope.manifest_startup import (
            production_manifest_required,
            verify_startup_authorization_manifest,
        )

        path = Path(policy_dir) if policy_dir else _DEFAULT_POLICY_DIR
        stored = stored_manifest_path or os.environ.get("SCOPE_AUTHORIZATION_MANIFEST_PATH")
        pub = manifest_public_key_path or os.environ.get(
            "SCOPE_AUTHORIZATION_MANIFEST_PUBLIC_KEY"
        )
        require_sig = require_manifest_signature
        if require_sig is None:
            require_sig = production_manifest_required()
        verified_manifest = None
        if require_sig:
            verified_manifest = verify_startup_authorization_manifest(
                path,
                stored_manifest_path=stored,
                public_key_path=pub,
                require_signature=True,
                require_key_registry=True,
            )
        elif stored:
            verified_manifest = verify_startup_authorization_manifest(
                path,
                stored_manifest_path=stored,
                public_key_path=pub,
                require_signature=False,
                require_key_registry=False,
            )
        elif production_manifest_required():
            # Explicit require_manifest_signature=False under production mode
            # (evals/CLI): stamp with a locally rebuilt unsigned manifest.
            from scope.trust_manifest import build_authorization_manifest

            verified_manifest = build_authorization_manifest(path)
        if issuer_verifier is None:
            issuer_verifier = resolve_issuer_verifier_from_env()
        if manifest_verifier is None:
            manifest_verifier = resolve_manifest_verifier_from_env()
        return cls(
            PolicyStore.from_dir(path),
            ledger_path=ledger_path,
            ledger=ledger,
            session_store=session_store,
            tenant_id=tenant_id,
            authorization_manifest=verified_manifest,
            institutional_identity_resolver=institutional_identity_resolver,
            issuer_verifier=issuer_verifier,
            manifest_verifier=manifest_verifier,
            require_production_deps=require_production_deps,
        )

    @property
    def tenant_id(self) -> str | None:
        return getattr(self, "_tenant_id", None)

    def effective_queue_dir(self, queue_dir: str | Path | None = None) -> Path:
        """Resolve queue directory with optional tenant namespace."""
        import os

        from scope.errors import ScopeValidationError
        from scope.review_queue import resolve_queue_dir

        if queue_dir is None:
            queue_dir = os.environ.get("SCOPE_QUEUE_DIR")
        if self.tenant_id and queue_dir:
            raw = Path(queue_dir)
            if raw.name and raw.name != self.tenant_id:
                if list(raw.glob("SCOPE-QUEUE-*.json")) and raw.name != self.tenant_id:
                    raise ScopeValidationError(
                        f"Tenant {self.tenant_id!r} may not access queue directory "
                        f"owned by {raw.name!r}"
                    )
        return resolve_queue_dir(queue_dir, tenant_id=self.tenant_id)

    def create_packet(
        self,
        akta_record: str | Path | dict[str, Any] | None = None,
        akta_trigger: str | Path | dict[str, Any] | None = None,
        *,
        vsa_report: str | Path | dict[str, Any] | None = None,
        action_chain_id: str | None = None,
        review_mode: str | None = None,
    ) -> dict[str, Any]:
        packet = self._packet_builder.create_from_akta(
            akta_record,
            akta_trigger,
            vsa_report=vsa_report,
            action_chain_id=action_chain_id,
            review_mode=review_mode,
        )
        self._packet_created_at[packet["packet_id"]] = packet["created_at"]
        self.ledger.append(
            "packet_created",
            packet_id=packet["packet_id"],
            action_chain_id=packet.get("action_chain_id"),
            metadata={
                "created_at": packet["created_at"],
                "content_revision": packet.get("content_revision"),
                "packet_hash": packet.get("packet_hash"),
            },
        )
        assignment = resolve_review_assignment(packet, self.policy)
        self.ledger.append(
            "review_assigned",
            packet_id=packet["packet_id"],
            action_chain_id=packet.get("action_chain_id"),
            metadata=assignment,
        )
        if packet["review_request"].get("akta_admissibility") == "no_review_needed":
            self.ledger.append(
                "false_review_trigger",
                packet_id=packet["packet_id"],
                action_chain_id=packet.get("action_chain_id"),
                metadata={"reason": "Packet created despite no_review_needed admissibility"},
            )
        return packet

    def revise_packet(
        self,
        prior_packet: dict[str, Any],
        *,
        vsa_report: str | Path | dict[str, Any] | None = None,
        review_artifacts_update: dict[str, Any] | None = None,
        source_update: dict[str, Any] | None = None,
        scientific_context_update: dict[str, Any] | None = None,
        review_mode: str | None = None,
    ) -> dict[str, Any]:
        """
        Create a new freeze-profile content revision for additional evidence.

        Stable ``packet_id`` and ``action_chain_id``; never mutates the prior packet.
        Changing ``review_mode`` requires re-review before grant issuance.
        """
        packet = self._packet_builder.revise(
            prior_packet,
            vsa_report=vsa_report,
            review_artifacts_update=review_artifacts_update,
            source_update=source_update,
            scientific_context_update=scientific_context_update,
            review_mode=review_mode,
        )
        self._packet_created_at[packet["packet_id"]] = packet["created_at"]
        self.ledger.append(
            "packet_revised",
            packet_id=packet["packet_id"],
            action_chain_id=packet.get("action_chain_id"),
            metadata={
                "content_revision": packet.get("content_revision"),
                "supersedes_packet_hash": packet.get("supersedes_packet_hash"),
                "packet_hash": packet.get("packet_hash"),
            },
        )
        return packet

    def validate_packet(self, packet: dict[str, Any]) -> None:
        self._packet_builder.validate(packet)

    def open_review(self, packet_id: str, *, actor_id: str | None = None) -> dict[str, Any]:
        return self.ledger.append(
            "review_opened",
            packet_id=packet_id,
            actor_id=actor_id,
        )

    def record_artifact_viewed(
        self,
        packet_id: str,
        artifact_name: str,
        *,
        actor_id: str | None = None,
    ) -> dict[str, Any]:
        return self.ledger.append(
            "artifact_viewed",
            packet_id=packet_id,
            actor_id=actor_id,
            metadata={"artifact_name": artifact_name},
        )

    def _decision_ledger_metadata(
        self,
        packet: dict[str, Any],
        reviewer: dict[str, Any],
        decision_input: dict[str, Any],
        result: dict[str, Any],
    ) -> dict[str, Any]:
        ctx = packet.get("scientific_context", {})
        review_request = packet["review_request"]
        meta = {
            "decision_type": result["decision"]["type"],
            "review_duration_seconds": decision_input.get("review_duration_seconds"),
            "scientific_action_type": review_request["scientific_action_type"],
            "reviewer_role": reviewer.get("role"),
            "has_rationale": bool(str(decision_input.get("rationale", "")).strip()),
            "reviewer_confidence": decision_input.get(
                "reviewer_confidence",
                (result.get("confidence") or {}).get("reviewer_confidence"),
            ),
            "evidence_state": ctx.get("evidence_state"),
            "requested_scope": review_request.get("requested_scope"),
            "approved_scope": result["decision"].get("approved_scope"),
            "akta_blocked_tool_count": len(
                packet.get("akta_constraints", {}).get("blocked_tools", [])
            ),
            "scope_inference_source": review_request.get("scope_inference_source"),
        }
        created_at = self._packet_created_at.get(packet["packet_id"]) or packet.get("created_at")
        if created_at and result.get("decided_at"):
            try:
                start = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                end = datetime.fromisoformat(result["decided_at"].replace("Z", "+00:00"))
                meta["time_to_decision_seconds"] = (end - start).total_seconds()
            except ValueError:
                pass
        return meta

    def _emit_decision_quality_warnings(
        self,
        packet: dict[str, Any],
        result: dict[str, Any],
    ) -> None:
        ctx = packet.get("scientific_context", {})
        decision_type = result["decision"]["type"]
        if not self.policy.is_approval_decision(decision_type):
            return

        evidence_state = ctx.get("evidence_state")
        if is_weak_evidence(str(evidence_state) if evidence_state is not None else None):
            warn = emit_quality_warning(
                "approval_despite_low_evidence",
                f"Approval granted with weak evidence state: {evidence_state}.",
            )
            self.ledger.append(
                "quality_warning_emitted",
                packet_id=packet["packet_id"],
                decision_id=result["decision_id"],
                metadata=warn,
            )

        akta_blocked = packet.get("akta_constraints", {}).get("blocked_tools", [])
        approved_scope = result["decision"].get("approved_scope")
        if approved_scope and akta_blocked:
            grant_blocked_preview = set(
                packet.get("akta_constraints", {}).get("blocked_tools", [])
            )
            from scope.scopes import blocked_tools_for_scope

            scope_blocked = set(blocked_tools_for_scope(approved_scope, self.policy))
            merged = scope_blocked | grant_blocked_preview
            missing = [tool for tool in akta_blocked if tool not in merged]
            if missing:
                warn = emit_quality_warning(
                    "residual_block_violation",
                    f"Approval may not preserve AKTA blocked tools: {missing}",
                )
                self.ledger.append(
                    "quality_warning_emitted",
                    packet_id=packet["packet_id"],
                    decision_id=result["decision_id"],
                    metadata=warn,
                )

        requested_scope = packet["review_request"].get("requested_scope")
        approved = result["decision"].get("approved_scope")
        if approved and requested_scope:
            from scope.scopes import is_stronger

            if is_stronger(approved, requested_scope, self.policy):
                warn = emit_quality_warning(
                    "scope_overbreadth",
                    f"Reviewer approved {approved} when packet requested only {requested_scope}.",
                )
                self.ledger.append(
                    "quality_warning_emitted",
                    packet_id=packet["packet_id"],
                    decision_id=result["decision_id"],
                    metadata=warn,
                )

    def submit_decision(
        self,
        packet: dict[str, Any],
        reviewer: str | Path | dict[str, Any],
        decision: dict[str, Any],
        *,
        identity_token: str | None = None,
        enforce_rbac: bool | None = None,
        authenticated_principal: Any | None = None,
        credential_evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(reviewer, dict):
            with Path(reviewer).open(encoding="utf-8") as fh:
                reviewer_data = json.load(fh)
        else:
            reviewer_data = dict(reviewer)

        if authenticated_principal is not None:
            identity_source = getattr(
                authenticated_principal, "identity_source", "service_identity"
            )
            # Dev anonymous (caller_json) keeps caller-supplied reviewer identity.
            # Cryptographically verified principals overwrite spoofable reviewer JSON,
            # except verified signed service→reviewer delegations.
            delegated = bool(reviewer_data.get("service_delegation_verified"))
            if identity_source != "caller_json" and not delegated:
                caller_id = getattr(authenticated_principal, "caller_id", None)
                if caller_id:
                    reviewer_data["reviewer_id"] = str(caller_id)
                roles = getattr(authenticated_principal, "roles", None) or []
                if roles and not reviewer_data.get("role"):
                    reviewer_data["role"] = str(roles[0])
            evidence = credential_evidence
            if evidence is None:
                from scope.rest_auth import credential_evidence_from_principal

                evidence = credential_evidence_from_principal(authenticated_principal)
            if evidence:
                reviewer_data["credential_evidence"] = evidence
            if identity_token is None and identity_source != "caller_json":
                # Prefer bearer material already verified at the REST boundary.
                token_hint = (getattr(authenticated_principal, "claims", None) or {}).get(
                    "_raw_token"
                )
                if isinstance(token_hint, str) and token_hint:
                    identity_token = token_hint

        verified_identity = None
        if identity_token:
            from scope.identity import apply_identity_to_reviewer, verify_token_from_env

            verified_identity = verify_token_from_env(
                identity_token, policy_dir=self.policy.policy_dir
            )
            reviewer_data = apply_identity_to_reviewer(reviewer_data, verified_identity)

        from scope.authority import enforce_decision_authority, merge_authority_provenance
        from scope.identity_assurance import merge_identity_provenance, resolve_identity_assurance
        from scope.rbac import enforce_rbac_enabled

        should_enforce = enforce_rbac if enforce_rbac is not None else enforce_rbac_enabled()
        identity_context = resolve_identity_assurance(
            reviewer_data,
            policy_dir=self.policy.policy_dir,
            identity=verified_identity,
            enforce_institutional=should_enforce,
        )
        authority_result = enforce_decision_authority(
            reviewer_data,
            packet,
            decision,
            self.policy,
            identity_context=identity_context,
            enforce_rbac=should_enforce,
        )

        if not decision.get("co_reviewers"):
            assignment = resolve_review_assignment(packet, self.policy)
            if len(assignment.get("required_roles") or []) > 1:
                domain_overlay = packet.get("scientific_context", {}).get("domain_overlay")
                overlay = self.policy.get_domain_overlay(domain_overlay)
                mandatory = (overlay or {}).get("mandatory_session_roles") or []
                if mandatory or self.policy.requires_multi_reviewer_session(
                    packet["review_request"]["scientific_action_type"],
                    domain_overlay=domain_overlay,
                ):
                    from scope.errors import DecisionValidationError

                    raise DecisionValidationError(
                        f"Action requires multi-role review session "
                        f"(roles: {assignment['required_roles']}). "
                        "Use `scope review session create` and session vote workflow."
                    )

        result = self._decision_engine.submit(packet, reviewer_data, decision)
        result = merge_identity_provenance(result, identity_context)
        result = merge_authority_provenance(result, authority_result)
        if reviewer_data.get("credential_evidence"):
            provenance = dict(result.get("provenance") or {})
            provenance["credential_evidence"] = reviewer_data["credential_evidence"]
            result["provenance"] = provenance
        self._decision_engine.validate(result)
        result = self._stamp_authorization_manifest(result)
        self.ledger.append(
            "decision_submitted",
            actor_id=reviewer_data.get("reviewer_id"),
            reviewer_role=reviewer_data.get("role"),
            packet_id=packet["packet_id"],
            decision_id=result["decision_id"],
            action_chain_id=result.get("action_chain_id") or packet.get("action_chain_id"),
            metadata=self._decision_ledger_metadata(packet, reviewer_data, decision, result),
        )
        self._emit_decision_quality_warnings(packet, result)
        return result

    def validate_decision(
        self, decision: dict[str, Any], *, require_signature: bool = False
    ) -> None:
        self._decision_engine.validate(decision)
        if require_signature:
            from scope.signing import validate_signature_required

            validate_signature_required(decision, "decision_signature")

    def get_review_session(
        self,
        session_id: str,
        packet: dict[str, Any] | None = None,
    ) -> ReviewSession:
        artifact = self._session_store.load(session_id)
        if packet is None:
            packet = artifact.get("packet_snapshot")
            if not packet or not packet.get("review_request"):
                raise ValueError(
                    f"Session {session_id} requires full packet or stored packet_snapshot"
                )
        elif packet.get("packet_id") != artifact["packet_id"]:
            raise ValueError(
                f"Provided packet_id {packet.get('packet_id')} does not match session "
                f"{artifact['packet_id']}"
            )
        return ReviewSession.from_artifact(artifact, packet, self.policy)

    def session_status(self, session_id: str) -> dict[str, Any]:
        return self._session_store.status(session_id)

    def _persist_session(self, session: ReviewSession) -> None:
        self._session_store.save(session.to_artifact())

    def create_review_session(
        self,
        packet: dict[str, Any],
        *,
        quorum_policy: dict[str, Any] | None = None,
    ) -> ReviewSession:
        session = ReviewSession(packet, self.policy, quorum_policy=quorum_policy)
        self._persist_session(session)
        self.ledger.append(
            "review_session_created",
            packet_id=packet["packet_id"],
            metadata={"session_id": session.session_id},
        )
        return session

    def submit_session_decision(
        self,
        session: ReviewSession,
        packet: dict[str, Any],
        reviewer: dict[str, Any],
        decision: dict[str, Any],
        *,
        replace_vote: bool = False,
        identity_token: str | None = None,
        enforce_rbac: bool | None = None,
        authenticated_principal: Any | None = None,
        credential_evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        reviewer_data = dict(reviewer)
        if authenticated_principal is not None:
            identity_source = getattr(
                authenticated_principal, "identity_source", "service_identity"
            )
            delegated = bool(reviewer_data.get("service_delegation_verified"))
            if identity_source != "caller_json" and not delegated:
                caller_id = getattr(authenticated_principal, "caller_id", None)
                if caller_id:
                    reviewer_data["reviewer_id"] = str(caller_id)
                roles = getattr(authenticated_principal, "roles", None) or []
                if roles and not reviewer_data.get("role"):
                    reviewer_data["role"] = str(roles[0])
            evidence = credential_evidence
            if evidence is None:
                from scope.rest_auth import credential_evidence_from_principal

                evidence = credential_evidence_from_principal(authenticated_principal)
            if evidence:
                reviewer_data["credential_evidence"] = evidence

        verified_identity = None
        if identity_token:
            from scope.identity import apply_identity_to_reviewer, verify_token_from_env

            verified_identity = verify_token_from_env(
                identity_token, policy_dir=self.policy.policy_dir
            )
            reviewer_data = apply_identity_to_reviewer(reviewer_data, verified_identity)

        from scope.authority import enforce_decision_authority, merge_authority_provenance
        from scope.identity_assurance import merge_identity_provenance, resolve_identity_assurance
        from scope.rbac import enforce_rbac_enabled

        should_enforce = enforce_rbac if enforce_rbac is not None else enforce_rbac_enabled()
        identity_context = resolve_identity_assurance(
            reviewer_data,
            policy_dir=self.policy.policy_dir,
            identity=verified_identity,
            enforce_institutional=should_enforce,
        )
        veto_roles = session.quorum_policy.get("safety_veto_roles") or []
        authority_result = enforce_decision_authority(
            reviewer_data,
            packet,
            decision,
            self.policy,
            identity_context=identity_context,
            enforce_rbac=should_enforce,
            session_mode=True,
            allowed_veto_roles=veto_roles,
        )
        result = self._decision_engine.submit(
            packet,
            reviewer_data,
            decision,
            skip_co_review=True,
            session_mode=True,
            allowed_veto_roles=veto_roles,
        )
        result = merge_identity_provenance(result, identity_context)
        result = merge_authority_provenance(result, authority_result)
        self._decision_engine.validate(result)
        result = self._stamp_authorization_manifest(result)
        self.ledger.append(
            "decision_submitted",
            actor_id=reviewer_data.get("reviewer_id"),
            reviewer_role=reviewer_data.get("role"),
            packet_id=packet["packet_id"],
            decision_id=result["decision_id"],
            action_chain_id=result.get("action_chain_id") or packet.get("action_chain_id"),
            metadata=self._decision_ledger_metadata(packet, reviewer_data, decision, result),
        )
        session.add_vote(result, replace=replace_vote)
        self._persist_session(session)
        self._emit_decision_quality_warnings(packet, result)
        self.ledger.append(
            "reviewer_vote_recorded",
            actor_id=reviewer_data.get("reviewer_id"),
            reviewer_role=reviewer_data.get("role"),
            packet_id=packet["packet_id"],
            decision_id=result["decision_id"],
            action_chain_id=result.get("action_chain_id") or packet.get("action_chain_id"),
            metadata={
                "session_id": session.session_id,
                "replace_vote": replace_vote,
                "decision_type": result["decision"]["type"],
            },
        )
        return result

    def _finalize_grant_provenance(
        self,
        grant: dict[str, Any],
        decision: dict[str, Any],
        *,
        signing_provider: str | None = None,
    ) -> dict[str, Any]:
        """Copy identity/signing assurance from decision into grant provenance (no hash)."""
        from scope.signing_assurance import (
            SAL0,
            SAL1,
            check_minimum_signing_assurance,
            resolve_signing_assurance_level,
        )

        approved_scope = decision.get("decision", {}).get("approved_scope")
        sal = resolve_signing_assurance_level(
            decision,
            provider_name=signing_provider,
            reviewer_id=(decision.get("reviewer") or {}).get("reviewer_id"),
        )
        if sal == SAL0 and decision.get("decision_signature"):
            sal = SAL1
        check_minimum_signing_assurance(
            sal,
            self.policy.policy_dir,
            approved_scope=str(approved_scope) if approved_scope else None,
        )

        provenance = dict(grant.get("provenance") or {})
        dec_prov = decision.get("provenance") or {}
        for field in (
            "identity_assurance_level",
            "role_resolution_source",
            "identity_source",
            "delegation_id",
            "identity_claim_hash",
            "authority_checks",
        ):
            if field in dec_prov:
                provenance[field] = dec_prov[field]
        provenance.setdefault("identity_assurance_level", "IAL0")
        provenance.setdefault("identity_source", "caller_json")
        provenance.setdefault("role_resolution_source", "caller_supplied")
        provenance.setdefault(
            "authority_checks",
            dec_prov.get("authority_checks")
            or {
                "rbac_enforced": False,
                "rbac_role_valid": False,
                "scope_role_valid": False,
                "scope_approval_valid": False,
                "delegation_id": None,
            },
        )
        provenance["signing_assurance_level"] = sal
        grant = self._stamp_authorization_manifest(grant, provenance_mut=provenance)
        grant["provenance"] = provenance
        return grant

    def _stamp_authorization_manifest(
        self,
        artifact: dict[str, Any],
        *,
        provenance_mut: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Attach signed manifest hash + key ID; fail closed when manifest is mandatory."""
        from scope.errors import ScopeValidationError
        from scope.manifest_startup import production_manifest_required

        provenance = provenance_mut if provenance_mut is not None else dict(
            artifact.get("provenance") or {}
        )
        m_hash = getattr(self, "authorization_manifest_hash", None)
        m_key = getattr(self, "authorization_manifest_key_id", None)
        if m_hash:
            artifact["authorization_manifest_hash"] = m_hash
            provenance["authorization_manifest_hash"] = m_hash
            provenance["manifest_hash"] = m_hash
            if m_key:
                artifact["authorization_manifest_signing_key_id"] = m_key
                provenance["authorization_manifest_signing_key_id"] = m_key
                provenance["manifest_signature_key_id"] = m_key
        elif production_manifest_required():
            raise ScopeValidationError(
                "Production/institutional profiles require an authenticated "
                "authorization manifest on the engine before issuing decisions or grants"
            )
        if provenance_mut is None:
            artifact["provenance"] = provenance
        return artifact

    def issue_grant_from_session(
        self,
        session: ReviewSession,
        packet: dict[str, Any],
        decisions: list[dict[str, Any]],
        *,
        issuer_signer: Signer | None = None,
    ) -> dict[str, Any]:
        from scope.config import is_production_mode
        from scope.decision_verification import (
            VerifiedDecision,
            make_dev_verified_decision,
            verify_decision_for_grant,
        )
        from scope.errors import GrantValidationError
        from scope.hash import compute_hash
        from scope.identity_assurance import enforce_production_identity
        from scope.session_provenance import aggregate_session_grant_provenance
        from scope.session_resolution import (
            build_session_resolution_artifact,
            cryptographically_verified_status,
            enforce_same_reviewer_role_policy,
            provisional_status,
        )
        from scope.signing_assurance import SAL0

        # P0-E / WS6: verify every *active* (non-superseded) session decision.
        # Forged, expired, revoked, or packet-mismatched votes are excluded;
        # if a required role is thereby missing, quorum fails.
        # Superseded votes never contribute.
        from scope.review_mode import (
            assert_modes_consistent,
            effective_review_mode_for_grant,
            grants_permitted,
        )

        # Fail closed before session resolution can invent authority (AS-03).
        session_artifact = session.to_artifact()
        mode = assert_modes_consistent(packet=packet, session=session_artifact)
        if mode is None:
            mode = effective_review_mode_for_grant(
                packet=packet, session=session_artifact
            )
        if mode is not None and not grants_permitted(mode):
            raise GrantValidationError(
                f"review_mode '{mode}' does not permit grant issuance "
                "(session resolution cannot bypass pilot mode gates)"
            )

        provisional = provisional_status(session)
        active = session.active_votes()
        superseded_ids = session.superseded_vote_ids()
        decisions_by_id = {d["decision_id"]: d for d in decisions}

        verified_by_id: dict[str, VerifiedDecision] = {}
        excluded: list[dict[str, Any]] = []
        for vote in active:
            decision = decisions_by_id.get(vote["decision_id"])
            if decision is None:
                # Fall back to canonical_decision retained on the vote.
                decision = vote.get("canonical_decision")
            if not isinstance(decision, dict):
                excluded.append(
                    {
                        "vote_id": vote.get("vote_id"),
                        "decision_id": vote["decision_id"],
                        "reviewer_role": vote["reviewer_role"],
                        "reason": "missing_decision_artifact",
                    }
                )
                continue
            try:
                enforce_production_identity(decision)
                if decision.get("decision_signature"):
                    verified_by_id[decision["decision_id"]] = verify_decision_for_grant(
                        decision,
                        packet,
                        self.policy,
                        identity_resolver=self.institutional_identity_resolver,
                        expected_tenant_id=self.tenant_id,
                    )
                elif is_production_mode():
                    raise GrantValidationError(
                        "Production session grants require every decision to be signed "
                        f"(missing signature on {decision.get('decision_id')})"
                    )
                else:
                    verified_by_id[decision["decision_id"]] = make_dev_verified_decision(
                        decision,
                        packet_hash=str(packet.get("packet_hash") or ""),
                        signing_assurance=SAL0,
                    )
            except Exception as exc:
                excluded.append(
                    {
                        "vote_id": vote.get("vote_id"),
                        "decision_id": vote["decision_id"],
                        "reviewer_id": vote.get("reviewer_id"),
                        "reviewer_role": vote["reviewer_role"],
                        "reason": str(exc),
                    }
                )

        # Temporarily restrict session votes to verified active approvals for resolve.
        verified_active = [
            v for v in active if v["decision_id"] in verified_by_id
        ]
        if not verified_active and active:
            raise GrantValidationError(
                "No session votes passed cryptographic verification; "
                f"excluded={excluded}"
            )
        enforce_same_reviewer_role_policy(verified_active, session.quorum_policy)
        original_votes = list(session.votes)
        try:
            # Resolve using only verified non-superseded votes.
            session.votes = [
                {**v, "superseded": False}
                for v in verified_active
            ]
            resolution = session.resolve()
        except GrantValidationError:
            # Surface required-role exclusion clearly when verification dropped a role.
            missing_roles = [
                r
                for r in session.required_roles
                if r not in {v["reviewer_role"] for v in verified_active}
            ]
            if missing_roles and any(
                e.get("reviewer_role") in missing_roles for e in excluded
            ):
                raise GrantValidationError(
                    f"Quorum not met after excluding unverifiable votes: "
                    f"missing roles {missing_roles}; excluded={excluded}"
                ) from None
            raise
        finally:
            session.votes = original_votes

        resolution["resolution_hash"] = compute_hash(resolution)
        resolution["excluded_votes"] = excluded
        resolution["provisional_status"] = provisional
        crypto_status = cryptographically_verified_status(
            verified_decision_ids=list(resolution["contributing_decisions"]),
            excluded_vote_ids=excluded,
            quorum_met=True,
            safety_veto=False,
        )
        resolution["cryptographically_verified_status"] = crypto_status
        first_id = resolution["contributing_decisions"][0]
        primary = decisions_by_id.get(first_id) or next(
            v.get("canonical_decision")
            for v in verified_active
            if v["decision_id"] == first_id
        )
        if not isinstance(primary, dict):
            raise GrantValidationError(f"Missing primary decision {first_id}")
        # Ensure contributing decisions only include verified active ones.
        decisions = [
            decisions_by_id[did]
            for did in resolution["contributing_decisions"]
            if did in decisions_by_id
        ] or [
            v["canonical_decision"]
            for v in verified_active
            if v["decision_id"] in resolution["contributing_decisions"]
            and isinstance(v.get("canonical_decision"), dict)
        ]
        merged = dict(primary)
        merged["decision"] = dict(primary.get("decision") or {})
        merged["decision"]["approved_scope"] = resolution["approved_scope"]
        resolved_env = resolution.get("resolved_authorization_envelope") or resolution.get(
            "authorization_envelope"
        )
        if resolved_env:
            merged["decision"]["authorization_envelope"] = resolved_env
            merged["decision"]["approved_authorization_envelope"] = resolved_env
        merged["session_resolution"] = resolution
        contributing_signatures = []
        contributing_decisions: list[dict[str, Any]] = []
        contributing_verified_payloads: list[dict[str, Any]] = []
        for decision in decisions:
            if decision["decision_id"] in resolution["contributing_decisions"]:
                if decision["decision_id"] not in verified_by_id:
                    raise GrantValidationError(
                        f"Contributing decision {decision['decision_id']} was not verified"
                    )
                contributing_decisions.append(decision)
                verified_item = verified_by_id[decision["decision_id"]]
                contributing_verified_payloads.append(
                    {
                        "decision_id": decision["decision_id"],
                        "decision_hash": decision.get("decision_hash"),
                        "verified_reviewer_id": verified_item.verified_reviewer_id,
                        "verified_roles": list(verified_item.verified_roles),
                        "verified_identity_assurance": (
                            verified_item.verified_identity_assurance
                        ),
                        "institutional_reviewer": (
                            verified_item.verified_institutional_reviewer.as_dict()
                            if verified_item.verified_institutional_reviewer
                            else None
                        ),
                    }
                )
                entry = {
                    "decision_id": decision["decision_id"],
                    "reviewer_id": decision["reviewer"]["reviewer_id"],
                    "reviewer_role": decision["reviewer"]["role"],
                }
                for field in (
                    "decision_signature",
                    "reviewer_public_key_ref",
                    "signature_algorithm",
                    "signed_payload_hash",
                ):
                    if decision.get(field):
                        entry[field] = decision[field]
                contributing_signatures.append(entry)

        verified_primary = verified_by_id[primary["decision_id"]]
        verified = VerifiedDecision(
            decision={
                **verified_primary.as_dict(),
                "decision": merged["decision"],
                "session_resolution": resolution,
            },
            verified_reviewer_id=verified_primary.verified_reviewer_id,
            verified_roles=verified_primary.verified_roles,
            verified_identity_assurance=verified_primary.verified_identity_assurance,
            verified_signing_assurance=verified_primary.verified_signing_assurance,
            verified_key_id=verified_primary.verified_key_id,
            verified_packet_hash=verified_primary.verified_packet_hash,
            verified_policy_manifest_hash=verified_primary.verified_policy_manifest_hash,
            verification_timestamp=verified_primary.verification_timestamp,
            steps_completed=verified_primary.steps_completed
            + ("session_full_vote_verification",),
            verified_institutional_reviewer=(
                verified_primary.verified_institutional_reviewer
            ),
        )

        if issuer_signer is None and is_production_mode():
            raise GrantValidationError("Production session grants require an issuer signer")

        # Only a signed session resolution may authorize session grant issuance.
        session_provenance = aggregate_session_grant_provenance(
            session, contributing_decisions
        )
        verified_roles = sorted(
            {
                str(role)
                for vd in verified_by_id.values()
                if vd.decision_id in resolution["contributing_decisions"]
                for role in vd.verified_roles
            }
            or set(resolution.get("contributing_roles") or [])
        )
        resolver_identity: dict[str, Any] = {
            "resolver_id": (
                (issuer_signer.public_key_ref() if issuer_signer is not None else None)
                or getattr(self, "authorization_manifest_key_id", None)
                or "scope-session-resolver"
            ),
        }
        if self.tenant_id:
            resolver_identity["tenant_id"] = self.tenant_id

        resolution_artifact = build_session_resolution_artifact(
            session_id=session.session_id,
            packet_id=str(packet.get("packet_id") or ""),
            packet_hash=str(packet.get("packet_hash") or ""),
            verified_decision_ids=list(resolution["contributing_decisions"]),
            verified_reviewer_ids=sorted(
                {d["reviewer"]["reviewer_id"] for d in contributing_decisions}
            ),
            verified_roles=verified_roles,
            excluded_vote_ids=excluded,
            superseded_vote_ids=superseded_ids,
            quorum_policy_hash=session_provenance["quorum_policy_hash"],
            resolved_authorization_envelope=resolved_env or {},
            resolver_identity=resolver_identity,
            resolver_signer=issuer_signer,
            provisional_status_value=provisional,
            cryptographically_verified_status_value=crypto_status,
            contributing_verified_decisions=contributing_verified_payloads,
            require_signature=is_production_mode() or issuer_signer is not None,
        )
        resolution["resolution_hash"] = resolution_artifact["resolution_hash"]
        merged["session_resolution"] = resolution

        grant_draft = self._grant_engine.issue(
            packet,
            verified,
            contributing_signatures=contributing_signatures,
            constraints=(
                {"tenant_id": self.tenant_id} if self.tenant_id else None
            ),
        )
        from scope.grant_finalizer import GrantDraft, finalize_and_sign_grant, thaw_grant

        body = self._finalize_grant_provenance(grant_draft.body, merged)
        provenance = dict(body.get("provenance") or {})
        provenance.update(session_provenance)
        provenance["provisional_status"] = provisional
        provenance["cryptographically_verified_status"] = crypto_status
        body["provenance"] = provenance
        source = dict(body.get("source") or {})
        source["session_id"] = session.session_id
        session_resolution_id = (
            resolution_artifact.get("session_resolution_id")
            or f"{session.session_id}-resolution"
        )
        source["session_resolution_id"] = session_resolution_id
        source["contributing_decision_ids"] = list(resolution["contributing_decisions"])
        contributing_hashes: list[str] = []
        for decision_id in resolution["contributing_decisions"]:
            decision_obj = decisions_by_id.get(decision_id) or {}
            decision_hash = decision_obj.get("decision_hash")
            if not decision_hash:
                raise GrantValidationError(
                    f"insufficient_review_context: missing decision_hash for {decision_id}"
                )
            contributing_hashes.append(str(decision_hash))
        source["contributing_decision_hashes"] = contributing_hashes
        source["quorum_policy_hash"] = session_provenance["quorum_policy_hash"]
        # Copy resolution hash; do not re-canonicalize the foreign-signed artifact.
        source["resolution_hash"] = resolution_artifact["resolution_hash"]
        source["session_resolution_hash"] = resolution_artifact["resolution_hash"]
        body["source"] = source
        body["session_resolution_artifact"] = resolution_artifact
        grant = finalize_and_sign_grant(GrantDraft(body=body), issuer_signer)
        self._grant_engine.validate(grant)
        grant_dict = thaw_grant(grant)
        akta_blocked = packet.get("akta_constraints", {}).get("blocked_tools", [])
        grant_blocked = grant_dict.get("authorization", {}).get("blocked_tools", [])
        preserved = all(tool in grant_blocked for tool in akta_blocked)
        auth_event_metadata = {
            "scientific_action_type": packet["review_request"]["scientific_action_type"],
            "residual_blocks_preserved": preserved,
            "session_id": session.session_id,
            "resolution_hash": resolution_artifact["resolution_hash"],
            "verified_decision_ids": list(resolution["contributing_decisions"]),
            "excluded_vote_ids": excluded,
            "superseded_vote_ids": superseded_ids,
            "provisional_status": provisional,
            "cryptographically_verified_status": crypto_status,
            "session_resolution_artifact": resolution_artifact,
            "contributing_verified_decisions": contributing_verified_payloads,
        }
        if hasattr(self.ledger, "persist_auth_transaction"):
            self.ledger.persist_auth_transaction(
                decision=merged,
                grant=grant_dict,
            )
            self.ledger.append(
                "session_resolution_recorded",
                packet_id=packet["packet_id"],
                decision_id=merged["decision_id"],
                grant_id=grant_dict["grant_id"],
                metadata=auth_event_metadata,
            )
        else:
            self.ledger.append(
                "grant_issued",
                packet_id=packet["packet_id"],
                decision_id=merged["decision_id"],
                grant_id=grant_dict["grant_id"],
                action_chain_id=packet.get("action_chain_id")
                or grant_dict.get("source", {}).get("action_chain_id"),
                metadata=auth_event_metadata,
            )
        return grant

    def export_session_pack(
        self,
        session: ReviewSession,
        packet: dict[str, Any],
        decisions: list[dict[str, Any]],
        *,
        grant: dict[str, Any] | None = None,
        out_dir: str | Path,
    ) -> dict[str, Any]:
        """Export completed multi-review session artifacts to ``out_dir``."""
        from scope.session_export import export_session_pack

        resolution = session.resolve()
        from scope.hash import compute_hash

        if "resolution_hash" not in resolution:
            resolution["resolution_hash"] = compute_hash(resolution)
        written = export_session_pack(
            session,
            packet=packet,
            decisions=decisions,
            resolution=resolution,
            grant=grant,
            out_dir=out_dir,
        )
        return {key: str(path) for key, path in written.items()}

    def issue_grant(
        self,
        packet: dict[str, Any],
        decision: dict[str, Any],
        *,
        constraints: dict[str, Any] | None = None,
        signing_provider: str | None = None,
        issuer_signer: Signer | None = None,
    ) -> dict[str, Any]:
        from scope.config import is_production_mode
        from scope.decision_verification import (
            VerifiedDecision,
            verify_decision_for_grant,
        )
        from scope.errors import GrantValidationError
        from scope.identity_assurance import enforce_production_identity
        from scope.ids import utc_now_iso
        from scope.review_mode import enforce_review_mode_for_grant
        from scope.signing_assurance import SAL0

        # Pilot mode gate before any grant assembly (AS-03); no CLI/REST bypass.
        enforce_review_mode_for_grant(
            packet=packet,
            decision=decision,
            policy_dir=self.policy.policy_dir,
        )

        if not decision.get("decision_signature"):
            if is_production_mode():
                raise GrantValidationError(
                    "Production mode requires a cryptographically verified signed decision"
                )
            # Development-only path: explicit VerifiedDecision without crypto (SAL0).
            enforce_production_identity(decision)
            from scope.decision_verification import make_dev_verified_decision

            verified = make_dev_verified_decision(
                dict(decision),
                packet_hash=str(packet.get("packet_hash") or ""),
                signing_assurance=SAL0,
            )
        else:
            enforce_production_identity(decision)
            verified = verify_decision_for_grant(
                decision,
                packet,
                self.policy,
                schema=load_schema("scope_decision.schema.json"),
                provider_name=signing_provider,
                identity_resolver=self.institutional_identity_resolver,
                expected_tenant_id=self.tenant_id,
            )

        approved_scope = decision.get("decision", {}).get("approved_scope")
        from scope.grant_finalizer import GrantDraft, finalize_and_sign_grant, thaw_grant

        merged_constraints = dict(constraints or {})
        if self.tenant_id and "tenant_id" not in merged_constraints:
            merged_constraints["tenant_id"] = self.tenant_id

        draft = self._grant_engine.issue(
            packet,
            verified,
            constraints=merged_constraints or None,
        )
        body = self._finalize_grant_provenance(
            draft.body, decision, signing_provider=signing_provider
        )
        # Prefer computed SAL from verification over any stored decision field
        provenance = dict(body.get("provenance") or {})
        provenance["signing_assurance_level"] = verified.computed_signing_assurance_level
        provenance["verification_timestamp"] = verified.verification_timestamp
        body["provenance"] = provenance
        grant = finalize_and_sign_grant(GrantDraft(body=body), issuer_signer)
        self._grant_engine.validate(grant)
        grant_dict = thaw_grant(grant)

        akta_blocked = packet.get("akta_constraints", {}).get("blocked_tools", [])
        grant_blocked = grant_dict.get("authorization", {}).get("blocked_tools", [])
        preserved = all(tool in grant_blocked for tool in akta_blocked)

        # Prefer atomic auth transaction on SQLite/PostgreSQL backends.
        if hasattr(self.ledger, "persist_auth_transaction"):
            self.ledger.persist_auth_transaction(
                decision=decision,
                grant=grant_dict,
                queue_transition=constraints.get("queue_transition")
                if isinstance(constraints, dict)
                else None,
            )
        else:
            self.ledger.append(
                "grant_issued",
                packet_id=packet["packet_id"],
                decision_id=decision["decision_id"],
                grant_id=grant_dict["grant_id"],
                action_chain_id=packet.get("action_chain_id")
                or grant_dict.get("source", {}).get("action_chain_id"),
                metadata={
                    "scientific_action_type": packet["review_request"]["scientific_action_type"],
                    "residual_blocks_preserved": preserved,
                    "approved_scope": approved_scope,
                },
            )
        return grant


    def revoke_grant(
        self,
        grant_id: str,
        *,
        reason: str = "Manual revocation",
        reviewer_withdrawal: bool = False,
    ) -> dict[str, Any]:
        metadata: dict[str, Any] = {"reason": reason}
        if reviewer_withdrawal:
            metadata["reviewer_withdrawal"] = True
            event_type = "reviewer_withdrawal"
        else:
            event_type = "grant_revoked"
        return self.ledger.append(
            event_type,
            grant_id=grant_id,
            metadata=metadata,
        )

    def supersede_grant(
        self,
        grant_id: str,
        *,
        reason: str = "Grant superseded",
        successor_grant_id: str | None = None,
    ) -> dict[str, Any]:
        metadata: dict[str, Any] = {"reason": reason}
        if successor_grant_id:
            metadata["successor_grant_id"] = successor_grant_id
        return self.ledger.append(
            "grant_superseded",
            grant_id=grant_id,
            metadata=metadata,
        )

    def grant_status(self, grant_id: str) -> dict[str, Any]:
        from scope.ledger_status import maximum_uses_from_grant

        maximum_uses = None
        loaded = None
        if hasattr(self.ledger, "load_auth_artifact"):
            loaded = self.ledger.load_auth_artifact(grant_id, artifact_type="grant")
            if isinstance(loaded, dict):
                from scope.grant_profiles import validate_grant_against_profile

                validate_grant_against_profile(loaded)
                maximum_uses = maximum_uses_from_grant(loaded)
        try:
            status = self.ledger.grant_status(grant_id, maximum_uses=maximum_uses)
        except TypeError:
            status = self.ledger.grant_status(grant_id)
        if isinstance(loaded, dict):
            status = dict(status)
            status["grant_profile_validated"] = True
        return status

    def issue_grant_status_attestation(
        self,
        grant_id: str,
        *,
        signer: Any | None = None,
        audience: str | None = None,
    ) -> dict[str, Any]:
        """
        Issue a signed grant-status attestation bound to the canonical grant hash.

        Returns a finalized attestation dict (FinalizedGrantStatus shape).
        """
        from datetime import datetime, timezone

        from scientific_authorization_contracts.hashing import attach_hash
        from scientific_authorization_contracts.status import (
            build_status_attestation_payload,
            require_valid_status_attestation,
        )

        from scope.errors import GrantValidationError
        from scope.signing import Signer, verify_artifact_signature

        grant = self._load_grant_from_ledger(grant_id)
        grant_hash = grant.get("grant_hash")
        if not grant_hash:
            raise GrantValidationError("Persisted grant missing grant_hash")
        status = self.grant_status(grant_id)
        issuer_signer: Signer | None = signer or getattr(self, "_issuer_signer", None)
        trust_root = None
        if isinstance(grant.get("provenance"), dict):
            trust_root = grant["provenance"].get("scope_trust_root_hash")
        checked_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
            "+00:00", "Z"
        )
        payload = build_status_attestation_payload(
            grant_id=str(grant.get("grant_id") or grant_id),
            grant_hash=str(grant_hash),
            status=str(status.get("status") or "active"),
            checked_at=checked_at,
            trust_root_hash=trust_root,
            audience=audience,
            use_count=int(status.get("use_count") or status.get("uses_consumed") or 0),
            maximum_uses=status.get("maximum_uses"),
            remaining_uses=status.get("remaining_uses", status.get("cardinality_remaining")),
            last_use_event_id=status.get("last_use_event_id"),
            last_use_sequence=status.get("last_use_sequence"),
            flags={
                "revoked": bool(status.get("revoked")),
                "expired": bool(status.get("expired")),
                "superseded": bool(status.get("superseded")),
            },
            issuer_identity=(grant.get("issuer") or {}).get("issuer_identity"),
            issuer_key_id=(
                issuer_signer.public_key_ref()
                if issuer_signer is not None
                else (grant.get("issuer") or {}).get("issuer_key_id")
            ),
            action_chain_id=(grant.get("source") or {}).get("action_chain_id"),
        )
        hashed = attach_hash(payload, "status_hash")
        if issuer_signer is None:
            require_valid_status_attestation(hashed)
            return hashed
        hashed["signature_algorithm"] = "Ed25519"
        hashed["signed_payload_hash"] = hashed["status_hash"]
        hashed["status_signature"] = issuer_signer.sign(hashed, "status_hash")
        if not verify_artifact_signature(
            hashed,
            issuer_signer,
            hash_field="status_hash",
            signature_field="status_signature",
        ):
            raise GrantValidationError("Status attestation signature verification failed")
        require_valid_status_attestation(hashed)
        return hashed

    def preflight_authorize(self, grant_id: str, action: Any) -> Any:
        """Evaluate grant containment without consuming cardinality."""
        return self._authorize(
            grant_id=grant_id,
            action=action,
            consume=False,
            idempotency_key=None,
            require_bound_context=True,
        )

    def authorize_and_consume(
        self,
        grant_id: str,
        action: Any,
        idempotency_key: str,
    ) -> Any:
        """Canonical runtime API: tenant-bound load, full containment, atomic consume."""
        if not idempotency_key or not str(idempotency_key).strip():
            from scope.errors import GrantValidationError

            raise GrantValidationError("authorize_and_consume requires idempotency_key")
        return self._authorize(
            grant_id=grant_id,
            action=action,
            consume=True,
            idempotency_key=str(idempotency_key),
            require_bound_context=True,
        )

    def _load_grant_from_ledger(self, grant_id: str) -> dict[str, Any]:
        from scope.errors import GrantValidationError

        loaded = None
        if hasattr(self.ledger, "load_auth_artifact"):
            loaded = self.ledger.load_auth_artifact(grant_id, artifact_type="grant")
        if loaded is None:
            raise GrantValidationError(
                f"Grant {grant_id} not found in authoritative tenant-bound storage"
            )
        return loaded

    def _authorize(
        self,
        *,
        grant_id: str,
        action: Any,
        consume: bool,
        idempotency_key: str | None,
        require_bound_context: bool,
        grant: dict[str, Any] | None = None,
        legacy_expiration_extra: dict[str, Any] | None = None,
    ) -> Any:
        from scope.config import is_production_mode
        from scope.grant_runtime import (
            AuthorizationResult,
            RuntimeActionContext,
            enforce_envelope_against_runtime,
            verify_external_grant_artifact,
        )

        if isinstance(action, RuntimeActionContext):
            runtime = action
        else:
            runtime = RuntimeActionContext.from_dict(dict(action))

        if grant is None:
            grant = self._load_grant_from_ledger(grant_id)

        try:
            from scope.grant_profiles import validate_grant_against_profile

            validate_grant_against_profile(dict(grant))
        except Exception as exc:
            return AuthorizationResult(
                allowed=False,
                reason=str(exc),
                code="grant_schema_invalid",
                grant_id=grant_id,
            )

        if is_production_mode():
            try:
                verify_external_grant_artifact(
                    grant,
                    issuer_verifier=self._issuer_verifier,
                    require_issuer_signature=True,
                )
            except Exception as exc:
                return AuthorizationResult(
                    allowed=False,
                    reason=str(exc),
                    code="grant_not_authenticated",
                    grant_id=grant_id,
                )
        elif grant.get("grant_signature") and self._issuer_verifier is not None:
            try:
                verify_external_grant_artifact(
                    grant,
                    issuer_verifier=self._issuer_verifier,
                    require_issuer_signature=True,
                )
            except Exception as exc:
                return AuthorizationResult(
                    allowed=False,
                    reason=str(exc),
                    code="grant_not_authenticated",
                    grant_id=grant_id,
                )

        grant_id_value = str(grant.get("grant_id") or grant_id)
        from datetime import datetime, timezone

        from scope.ledger_status import action_hash_for_runtime, maximum_uses_from_grant
        from scope.runtime_evidence import (
            EVENT_REVOCATION_STATUS_OBSERVED,
            EVENT_RUNTIME_BLOCKED,
            EVENT_RUNTIME_CONSUME,
            EVENT_RUNTIME_PREFLIGHT,
            preflight_evidence_present,
            require_preflight_before_consume,
            revocation_status_observed_payload,
            runtime_blocked_payload,
            runtime_consume_payload,
            runtime_preflight_payload,
        )

        ledger_revoked = self.ledger.grant_revoked(grant_id_value)
        ledger_superseded = bool(
            hasattr(self.ledger, "grant_superseded")
            and self.ledger.grant_superseded(grant_id_value)
        )
        if hasattr(self.ledger, "grant_use_count"):
            uses_consumed = int(self.ledger.grant_use_count(grant_id_value))
        else:
            uses_consumed = 1 if self.ledger.grant_used(grant_id_value) else 0
        ledger_used = uses_consumed > 0
        action_hash = action_hash_for_runtime(runtime)
        chain_id = (grant.get("source") or {}).get("action_chain_id")
        abs_exp = (grant.get("expiration") or {}).get("absolute_expiration")
        checked_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
            "+00:00", "Z"
        )
        # Always observe revocation / expiration status at check time.
        from scope.expiration import is_expired

        expired_now = bool(
            is_expired(
                grant,
                runtime.expiration_context(legacy_expiration_extra),
                used=ledger_used,
            )
        )
        self.ledger.append(
            EVENT_REVOCATION_STATUS_OBSERVED,
            grant_id=grant_id_value,
            action_chain_id=chain_id,
            metadata=revocation_status_observed_payload(
                grant,
                revoked=ledger_revoked,
                superseded=ledger_superseded,
                expired=expired_now,
                checked_at=checked_at,
                absolute_expiration=abs_exp,
            ),
        )

        ok, reason, code = enforce_envelope_against_runtime(
            grant,
            runtime,
            ledger_used=ledger_used,
            ledger_revoked=ledger_revoked,
            ledger_superseded=ledger_superseded,
            uses_consumed=uses_consumed,
            expiration_context=runtime.expiration_context(legacy_expiration_extra),
            require_bound_context=require_bound_context,
        )
        if not ok:
            if ledger_revoked or ledger_superseded:
                pass
            elif ledger_used and (
                grant.get("constraints", {}).get("single_use")
                or (grant.get("authorization") or {})
                .get("authorization_envelope", {})
                .get("cardinality", {})
                .get("mode")
                == "single"
            ):
                self.ledger.append(
                    "grant_expired",
                    grant_id=grant_id_value,
                    action_chain_id=chain_id,
                    metadata={
                        "reason": "Single-use grant already consumed per ledger",
                        "requested_tool": runtime.requested_tool,
                        "post_approval_failure": True,
                    },
                )
            elif expired_now:
                self.ledger.append(
                    "grant_expired",
                    grant_id=grant_id_value,
                    action_chain_id=chain_id,
                    metadata={
                        "reason": reason or "Grant expired after context change.",
                        "requested_tool": runtime.requested_tool,
                        "scientific_action_type": grant.get("authorization", {}).get(
                            "approved_actions", ["unknown"]
                        )[0],
                        "post_approval_failure": True,
                    },
                )
            else:
                blocked_meta = runtime_blocked_payload(
                    grant,
                    code=code,
                    reason=reason
                    or f"Tool '{runtime.requested_tool}' not allowed by grant.",
                    requested_tool=runtime.requested_tool,
                    action_hash=action_hash,
                    uses_consumed=uses_consumed,
                    legacy_event_type="runtime_violation",
                )
                self.ledger.append(
                    EVENT_RUNTIME_BLOCKED,
                    grant_id=grant_id_value,
                    action_chain_id=chain_id,
                    metadata=blocked_meta,
                    action_hash=action_hash,
                )
            if not consume:
                # Still emit preflight evidence for reconstructability.
                self.ledger.append(
                    EVENT_RUNTIME_PREFLIGHT,
                    grant_id=grant_id_value,
                    action_chain_id=chain_id,
                    metadata=runtime_preflight_payload(
                        grant,
                        allowed=False,
                        code=code,
                        reason=reason,
                        requested_tool=runtime.requested_tool,
                        action_hash=action_hash,
                        uses_consumed=uses_consumed,
                    ),
                    action_hash=action_hash,
                )
            return AuthorizationResult(
                allowed=False,
                reason=reason,
                code=code,
                grant_id=grant_id_value,
                consumed=False,
            )

        if not consume:
            self.ledger.append(
                EVENT_RUNTIME_PREFLIGHT,
                grant_id=grant_id_value,
                action_chain_id=chain_id,
                metadata=runtime_preflight_payload(
                    grant,
                    allowed=True,
                    code="allowed",
                    reason=None,
                    requested_tool=runtime.requested_tool,
                    action_hash=action_hash,
                    uses_consumed=uses_consumed,
                ),
                action_hash=action_hash,
            )
            return AuthorizationResult(
                allowed=True,
                reason=None,
                code="allowed",
                grant_id=grant_id_value,
                consumed=False,
                uses=uses_consumed,
            )

        policy_dir = getattr(getattr(self, "policy", None), "policy_dir", None)
        if require_preflight_before_consume(policy_dir):
            events = (
                self.ledger.events_for_grant(grant_id_value)
                if hasattr(self.ledger, "events_for_grant")
                else [
                    e
                    for e in self.ledger.events()
                    if e.get("grant_id") == grant_id_value
                ]
            )
            if not preflight_evidence_present(
                events, grant_id=grant_id_value, action_hash=action_hash
            ):
                blocked_meta = runtime_blocked_payload(
                    grant,
                    code="preflight_required",
                    reason=(
                        "authorize_and_consume requires prior allowed runtime_preflight "
                        "for this grant and action_hash"
                    ),
                    requested_tool=runtime.requested_tool,
                    action_hash=action_hash,
                    uses_consumed=uses_consumed,
                )
                self.ledger.append(
                    EVENT_RUNTIME_BLOCKED,
                    grant_id=grant_id_value,
                    action_chain_id=chain_id,
                    metadata=blocked_meta,
                    action_hash=action_hash,
                )
                return AuthorizationResult(
                    allowed=False,
                    reason=blocked_meta["reason"],
                    code="preflight_required",
                    grant_id=grant_id_value,
                    consumed=False,
                )

        card = (
            (grant.get("authorization") or {})
            .get("authorization_envelope", {})
            .get("cardinality", {})
            or {}
        )
        mode = str(card.get("mode") or "unbounded")
        max_uses = maximum_uses_from_grant(grant)
        if max_uses is None and (
            mode == "single" or grant.get("constraints", {}).get("single_use")
        ):
            max_uses = 1
        # Hash of runtime action context — consume idempotency domain key component.
        # try_consume_grant_use is only reached after successful envelope checks above;
        # failed preflight must not reserve an idempotency key.
        consume_meta = runtime_consume_payload(
            grant,
            allowed=True,
            code="allowed",
            reason=None,
            requested_tool=runtime.requested_tool,
            action_hash=action_hash,
            idempotency_key=str(idempotency_key),
            uses_consumed=uses_consumed + 1,
            idempotent_replay=False,
        )
        consume_meta["action"] = runtime.to_dict()
        consume_meta["authorization_result"] = {"allowed": True, "code": "allowed"}
        if hasattr(self.ledger, "try_consume_grant_use"):
            result = self.ledger.try_consume_grant_use(
                grant_id_value,
                max_uses=int(max_uses) if max_uses is not None else None,
                metadata=consume_meta,
                idempotency_key=idempotency_key,
                action_hash=action_hash,
                action_chain_id=chain_id,
            )
            if not result.get("consumed"):
                return AuthorizationResult(
                    allowed=False,
                    reason=result.get("reason") or "Grant cardinality exhausted",
                    code=result.get("code") or "cardinality_exhausted",
                    grant_id=grant_id_value,
                    consumed=False,
                    uses=result.get("uses"),
                )
            event = result.get("event") or {}
            # Ensure chain id is present on the atomic consume row when backends support it.
            if chain_id and not event.get("action_chain_id") and hasattr(
                self.ledger, "append"
            ):
                pass
            return AuthorizationResult(
                allowed=True,
                reason=None,
                code="allowed",
                grant_id=grant_id_value,
                consumed=True,
                idempotent_replay=bool(result.get("idempotent_replay")),
                uses=result.get("uses"),
                event_id=event.get("event_id"),
            )

        append_kwargs: dict[str, Any] = {
            "grant_id": grant_id_value,
            "metadata": consume_meta,
            "action_hash": action_hash,
            "action_chain_id": chain_id,
        }
        if idempotency_key:
            append_kwargs["idempotency_key"] = idempotency_key
        try:
            event = self.ledger.append(EVENT_RUNTIME_CONSUME, **append_kwargs)
        except TypeError:
            event = self.ledger.append(
                EVENT_RUNTIME_CONSUME,
                grant_id=grant_id_value,
                metadata=consume_meta,
            )
        return AuthorizationResult(
            allowed=True,
            reason=None,
            code="allowed",
            grant_id=grant_id_value,
            consumed=True,
            uses=(uses_consumed + 1),
            event_id=event.get("event_id"),
        )

    def check_grant(
        self,
        grant: dict[str, Any] | str,
        requested_tool: str | None = None,
        context: dict[str, Any] | None = None,
        *,
        grant_id: str | None = None,
        requested_action: Any = None,
    ) -> bool:
        """Deprecated: prefer authorize_and_consume / preflight_authorize."""
        result = self.check_grant_detailed(
            grant,
            requested_tool,
            context,
            grant_id=grant_id,
            requested_action=requested_action,
        )
        return bool(result["allowed"])

    def check_grant_detailed(
        self,
        grant: dict[str, Any] | str | None = None,
        requested_tool: str | None = None,
        context: dict[str, Any] | None = None,
        *,
        grant_id: str | None = None,
        requested_action: Any = None,
    ) -> dict[str, Any]:
        """Deprecated thin wrapper over the canonical authorization path."""
        from scope.errors import GrantValidationError
        from scope.grant_runtime import RuntimeActionContext
        from scope.ids import new_event_id

        runtime: RuntimeActionContext | None = None
        if requested_action is not None:
            if isinstance(requested_action, RuntimeActionContext):
                runtime = requested_action
            else:
                runtime = RuntimeActionContext.from_dict(dict(requested_action))
        elif context and (requested_tool or context.get("requested_tool")):
            runtime = RuntimeActionContext.from_dict(
                {
                    **context,
                    "requested_tool": requested_tool or context["requested_tool"],
                }
            )
        elif requested_tool:
            runtime = RuntimeActionContext.from_dict(
                {**(context or {}), "requested_tool": requested_tool}
            )
        else:
            raise GrantValidationError("requested_tool / RuntimeActionContext required")

        gid = grant_id or (grant if isinstance(grant, str) else None)
        grant_dict: dict[str, Any] | None = grant if isinstance(grant, dict) else None

        if gid and grant_dict is None and hasattr(self.ledger, "load_auth_artifact"):
            result = self.authorize_and_consume(
                str(gid),
                runtime,
                idempotency_key=f"legacy-check:{new_event_id()}",
            )
            return cast(dict[str, Any], result.to_dict())

        if grant_dict is None:
            if gid:
                grant_dict = self._load_grant_from_ledger(str(gid))
            else:
                raise GrantValidationError("check_grant requires a grant dict or grant_id")

        result = self._authorize(
            grant_id=str(grant_dict.get("grant_id") or gid or ""),
            action=runtime,
            consume=True,
            idempotency_key=None,
            require_bound_context=False,
            grant=grant_dict,
            legacy_expiration_extra=dict(context or {}),
        )
        return cast(dict[str, Any], result.to_dict())

    def sign_decision(
        self,
        decision: dict[str, Any],
        signer: Signer,
    ) -> dict[str, Any]:
        from scope.hash import attach_hash
        from scope.identity_assurance import (
            IAL0,
            IAL1,
            IdentityAssuranceContext,
            merge_identity_provenance,
        )
        from scope.trust_manifest import build_authorization_manifest

        prepared = dict(decision)
        # Bind exact authorization-manifest hash into the signed payload.
        m_hash = getattr(self, "authorization_manifest_hash", None)
        if not m_hash:
            m_hash = str(
                build_authorization_manifest(self.policy.policy_dir).get("manifest_hash")
                or ""
            )
        if m_hash:
            prepared["authorization_manifest_hash"] = m_hash
            provenance = dict(prepared.get("provenance") or {})
            provenance["authorization_manifest_hash"] = m_hash
            prepared["provenance"] = provenance
            prepared = attach_hash(prepared, "decision_hash")

        current_ial = (prepared.get("provenance") or {}).get("identity_assurance_level", IAL0)
        if current_ial == IAL0:
            identity_context = IdentityAssuranceContext(
                identity_assurance_level=IAL1,
                role_resolution_source="local_signed_key",
                identity_source="local_signed_key",
                institutional_authority=False,
            )
            prepared = merge_identity_provenance(prepared, identity_context)
            prepared = attach_hash(prepared, "decision_hash")

        # Independence must be inside the hashed/signed payload (SCOPE-AS-02).
        from scope.reviewer_independence import (
            attach_independence_to_reviewer,
            enforce_independence_for_signing,
            requires_independence_enforcement,
        )

        reviewer = dict(prepared.get("reviewer") or {})
        ial = (prepared.get("provenance") or {}).get("identity_assurance_level")
        if requires_independence_enforcement(decision=prepared) or reviewer.get(
            "independence"
        ):
            # Validate against provenance IAL when independence already declares one;
            # do not inject signing-time IAL upgrades into the signed block.
            prepared["reviewer"] = attach_independence_to_reviewer(
                reviewer,
                identity_assurance_level=str(ial) if ial else None,
                decided_at=str(prepared.get("decided_at") or ""),
                enforce=requires_independence_enforcement(decision=prepared),
            )
            prepared = attach_hash(prepared, "decision_hash")
        enforce_independence_for_signing(prepared)

        return attach_signature(
            prepared,
            signer,
            hash_field="decision_hash",
            signature_field="decision_signature",
            reviewer_id=(prepared.get("reviewer") or {}).get("reviewer_id"),
            key_registry=self.policy.reviewer_key_registry,
        )

    def sign_grant(
        self,
        grant: dict[str, Any],
        signer: Signer,
    ) -> dict[str, Any]:
        """
        Admin re-sign / legacy path only.

        Deprecated for production issuance — use ``issue_grant(..., issuer_signer=...)``
        which routes through ``finalize_and_sign_grant``.
        """
        from scope.grant_finalizer import deprecate_post_issue_sign_grant

        deprecate_post_issue_sign_grant()
        return attach_signature(
            dict(grant),
            signer,
            hash_field="grant_hash",
            signature_field="grant_signature",
            key_registry=self.policy.reviewer_key_registry,
        )

    def verify_decision(
        self,
        decision: dict[str, Any],
        verifier: Signer | Verifier,
    ) -> bool:
        return verify_artifact_signature(
            decision, verifier, hash_field="decision_hash", signature_field="decision_signature"
        )

    def verify_grant(
        self,
        grant: dict[str, Any],
        verifier: Signer | Verifier,
    ) -> bool:
        from scope.hash import verify_hash

        if "grant_hash" not in grant or not verify_hash(grant, "grant_hash"):
            return False
        return verify_artifact_signature(
            grant, verifier, hash_field="grant_hash", signature_field="grant_signature"
        )

    def append_outcome_link(
        self,
        decision: dict[str, Any],
        *,
        outcome_class: str,
        grant: dict[str, Any] | None = None,
        execution_run_id: str | None = None,
        scientific_memory_outcome_id: str | None = None,
        calibration_refs: dict[str, Any] | None = None,
        recorded_at: str | None = None,
        notes: str | None = None,
        actor_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Append an outcome_link ledger event bound to decision/grant digests.

        Ledger event only — never mutates decision or grant bytes. Returns the
        hashed outcome_link artifact. A deeply frozen copy of the decision is
        available under ``_frozen_decision`` for callers that enforce in-memory
        immutability after linking (mutation raises ``TypeError``).
        """
        from scope.outcome_feedback import (
            EVENT_OUTCOME_LINK,
            build_outcome_link,
            freeze_decision,
            reject_decision_mutation_after_outcome,
        )

        reject_decision_mutation_after_outcome(decision, self.ledger.events())
        artifact = build_outcome_link(
            decision=decision,
            grant=grant,
            outcome_class=outcome_class,
            execution_run_id=execution_run_id,
            scientific_memory_outcome_id=scientific_memory_outcome_id,
            calibration_refs=calibration_refs,
            recorded_at=recorded_at,
            notes=notes,
        )
        # Strip non-schema sidecar before ledger persist
        ledger_meta = {
            k: v for k, v in artifact.items() if not str(k).startswith("_")
        }
        self.ledger.append(
            EVENT_OUTCOME_LINK,
            actor_id=actor_id
            or (decision.get("reviewer") or {}).get("reviewer_id"),
            packet_id=decision.get("packet_id"),
            decision_id=artifact["decision_id"],
            grant_id=artifact.get("grant_id"),
            action_chain_id=artifact["action_chain_id"],
            metadata=ledger_meta,
        )
        result = dict(artifact)
        result["_frozen_decision"] = freeze_decision(decision)
        return result

    def append_reviewer_reflection(
        self,
        decision: dict[str, Any],
        reflection_body: dict[str, Any] | str,
        *,
        reviewer_id: str | None = None,
        reflected_at: str | None = None,
        actor_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Append a reviewer_reflection ledger event pointing at ``decision_hash``.

        Ledger event only — never patches the original decision. Returns the
        hashed reflection artifact plus ``_frozen_decision``.
        """
        from scope.outcome_feedback import (
            EVENT_REVIEWER_REFLECTION,
            build_reviewer_reflection,
            freeze_decision,
            reject_decision_mutation_after_outcome,
        )

        reject_decision_mutation_after_outcome(decision, self.ledger.events())
        artifact = build_reviewer_reflection(
            decision=decision,
            reflection_body=reflection_body,
            reviewer_id=reviewer_id,
            reflected_at=reflected_at,
        )
        ledger_meta = {
            k: v for k, v in artifact.items() if not str(k).startswith("_")
        }
        self.ledger.append(
            EVENT_REVIEWER_REFLECTION,
            actor_id=actor_id or artifact.get("reviewer_id"),
            packet_id=decision.get("packet_id"),
            decision_id=artifact["decision_id"],
            action_chain_id=artifact["action_chain_id"],
            metadata=ledger_meta,
        )
        result = dict(artifact)
        result["_frozen_decision"] = freeze_decision(decision)
        return result

    def quality_report(self, *, queue_dir: str | Path | None = None) -> dict[str, Any]:
        report = analyze_ledger(self.ledger.events(), self.policy)
        qm = queue_metrics(str(self.effective_queue_dir(queue_dir)))
        report["metrics"]["open_queue_count"] = qm["open_queue_count"]
        report["metrics"]["overdue_queue_count"] = qm["overdue_queue_count"]
        report["metrics"]["ledger_delivery_failure_count"] = self.ledger.delivery_failure_count
        report["summary"]["open_queue_count"] = qm["open_queue_count"]
        report["summary"]["overdue_queue_count"] = qm["overdue_queue_count"]
        report["summary"]["ledger_delivery_failure_count"] = self.ledger.delivery_failure_count
        if qm["overdue_queue_count"] > 0:
            report["warnings"].append(
                {
                    "warning_type": "review_sla_overdue",
                    "reason": (
                        f"{qm['overdue_queue_count']} review queue entries are past SLA due date."
                    ),
                }
            )
        if self.ledger.delivery_failure_count > 0:
            report["warnings"].append(
                {
                    "warning_type": "ledger_delivery_failure",
                    "reason": (
                        f"{self.ledger.delivery_failure_count} ledger events failed remote "
                        "delivery or were spooled for retry."
                    ),
                }
            )
        return report

    def record_runtime_violation(
        self,
        grant_id: str,
        *,
        tool: str,
        reason: str,
        grant: dict[str, Any] | None = None,
        code: str | None = None,
        action_hash: str | None = None,
    ) -> dict[str, Any]:
        """Record a confirmed runtime block (canonical runtime_blocked subtype)."""
        from scope.runtime_evidence import (
            EVENT_RUNTIME_BLOCKED,
            runtime_blocked_payload,
        )

        grant_dict = grant
        if grant_dict is None and hasattr(self.ledger, "load_auth_artifact"):
            try:
                grant_dict = self.ledger.load_auth_artifact(grant_id, artifact_type="grant")
            except Exception:
                grant_dict = None
        meta = runtime_blocked_payload(
            grant_dict,
            code=code or "runtime_scope_violation",
            reason=reason,
            requested_tool=tool,
            action_hash=action_hash,
            legacy_event_type="runtime_scope_violation",
        )
        chain_id = meta.get("action_chain_id")
        return self.ledger.append(
            EVENT_RUNTIME_BLOCKED,
            grant_id=grant_id,
            action_chain_id=chain_id,
            metadata=meta,
        )

    def record_grant_expiration(
        self,
        grant_id: str,
        *,
        reason: str,
        packet_id: str | None = None,
    ) -> dict[str, Any]:
        """Record structured grant expiration event."""
        return self.ledger.append(
            "grant_expired",
            grant_id=grant_id,
            packet_id=packet_id,
            metadata={"reason": reason},
        )

    def create_review_queue(
        self,
        packet: dict[str, Any],
        *,
        queue_dir: str | Path | None = None,
        sla_hours: int = 72,
        auto_assign: bool = False,
    ) -> ReviewQueue:
        effective = self.effective_queue_dir(queue_dir)
        persist = True
        entry = ReviewQueue.create(
            packet,
            sla_hours=sla_hours,
            queue_dir=effective,
            persist=persist,
        )
        if auto_assign:
            reviewer = resolve_auto_assign(packet, self.policy)
            entry.assign(reviewer)
            if persist:
                entry.save()
        return entry

    def escalate_review_queues(
        self,
        *,
        queue_dir: str | Path | None = None,
        dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        from scope.workflow_escalation import emit_sla_breach_events, scan_overdue_queues

        breaches = scan_overdue_queues(
            str(self.effective_queue_dir(queue_dir)),
            self.policy.policy_dir,
            dry_run=dry_run,
        )
        if not dry_run:
            emit_sla_breach_events(self, breaches, policy_dir=self.policy.policy_dir)
        return breaches

    def assign_review_queue(
        self,
        queue: ReviewQueue | str | Path,
        reviewer: dict[str, Any],
        *,
        queue_path: str | Path | None = None,
    ) -> ReviewQueue:
        if isinstance(queue, ReviewQueue):
            entry = queue
            save_path = queue_path
        else:
            save_path = queue_path or queue
            entry = ReviewQueue.load(save_path)
        entry.assign(reviewer)
        entry.save(save_path)
        return entry

    def in_review_review_queue(self, queue: str | Path) -> ReviewQueue:
        entry = ReviewQueue.load(queue)
        entry.mark_in_review()
        entry.save(queue)
        return entry

    def needs_information_review_queue(
        self,
        queue: str | Path,
        *,
        reason: str = "",
    ) -> ReviewQueue:
        entry = ReviewQueue.load(queue)
        entry.mark_needs_information(reason=reason)
        entry.save(queue)
        return entry

    def reopen_review_queue(self, queue: str | Path) -> ReviewQueue:
        entry = ReviewQueue.load(queue)
        entry.reopen()
        entry.save(queue)
        return entry

    def expire_review_queue(self, queue: str | Path) -> ReviewQueue:
        entry = ReviewQueue.load(queue)
        entry.expire()
        entry.save(queue)
        return entry

    def information_received_review_queue(self, queue: str | Path) -> ReviewQueue:
        entry = ReviewQueue.load(queue)
        entry.mark_information_received()
        entry.save(queue)
        return entry

    def escalate_review_queue_entry(
        self,
        queue: str | Path,
        escalation_reviewer: dict[str, Any] | None = None,
        *,
        reason: str = "",
        actor_id: str | None = None,
    ) -> ReviewQueue:
        entry = ReviewQueue.load(queue)
        prior_status = entry.status
        entry.mark_escalated(
            escalation_reviewer,
            reason=reason,
            actor_id=actor_id,
        )
        entry.save(queue)
        self.ledger.append(
            "review_queue_escalated",
            packet_id=entry.to_artifact().get("packet_id"),
            actor_id=actor_id,
            metadata={
                "queue_id": entry.queue_id,
                "prior_status": prior_status,
                "escalation_reason": reason or None,
                "escalation_reviewer": escalation_reviewer,
            },
        )
        return entry

    def decide_review_queue(
        self,
        queue: str | Path,
        decision_id: str,
    ) -> ReviewQueue:
        entry = ReviewQueue.load(queue)
        entry.mark_decided(decision_id)
        entry.save(queue)
        return entry

    def grant_review_queue(
        self,
        queue: str | Path,
        grant_id: str,
    ) -> ReviewQueue:
        entry = ReviewQueue.load(queue)
        entry.mark_granted(grant_id)
        entry.save(queue)
        return entry

    def close_review_queue(
        self,
        queue: str | Path,
        *,
        reason: str = "",
    ) -> ReviewQueue:
        entry = ReviewQueue.load(queue)
        entry.close(reason=reason)
        entry.save(queue)
        return entry

    def cancel_review_queue(
        self,
        queue: str | Path,
        *,
        reason: str = "",
    ) -> ReviewQueue:
        entry = ReviewQueue.load(queue)
        entry.cancel(reason=reason)
        entry.save(queue)
        return entry

    def review_queue_status(self, *, queue_dir: str | Path | None = None) -> dict[str, Any]:
        return aggregate_queue_status(str(self.effective_queue_dir(queue_dir)))


__all__ = [
    "ScopeEngine",
    "Ed25519Signer",
    "Ed25519PublicVerifier",
    "create_session_store",
    "SessionStore",
    "__version__",
]
