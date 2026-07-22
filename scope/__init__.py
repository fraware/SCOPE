"""Scoped Scientific Authorization Protocol (SCOPE) 2.0."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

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
) -> ScopeLedger | SqliteScopeLedger | PostgresScopeLedger:
    """Select JSONL, SQLite, or PostgreSQL ledger from path/env."""
    backend = os.environ.get("SCOPE_LEDGER_BACKEND", "").lower()
    db_url = os.environ.get("SCOPE_LEDGER_DATABASE_URL")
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
        session_store: SessionStore | None = None,
        tenant_id: str | None = None,
    ) -> None:
        self.policy = policy
        self._tenant_id = tenant_id
        self.ledger = _build_ledger(ledger_path, tenant_id=tenant_id)
        self._session_store = session_store or MemorySessionStore()
        self._packet_builder = PacketBuilder(
            policy, schema=load_schema("scope_packet.schema.json")
        )
        self._decision_engine = DecisionEngine(
            policy, schema=load_schema("scope_decision.schema.json")
        )
        self._grant_engine = GrantEngine(policy, schema=load_schema("scope_grant.schema.json"))
        self._packet_created_at: dict[str, str] = {}

    @classmethod
    def from_policy_dir(
        cls,
        policy_dir: str | Path | None = None,
        *,
        ledger_path: str | Path | None = None,
        session_store: SessionStore | None = None,
        tenant_id: str | None = None,
    ) -> ScopeEngine:
        path = Path(policy_dir) if policy_dir else _DEFAULT_POLICY_DIR
        return cls(
            PolicyStore.from_dir(path),
            ledger_path=ledger_path,
            session_store=session_store,
            tenant_id=tenant_id,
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
    ) -> dict[str, Any]:
        packet = self._packet_builder.create_from_akta(
            akta_record, akta_trigger, vsa_report=vsa_report
        )
        self._packet_created_at[packet["packet_id"]] = packet["created_at"]
        self.ledger.append(
            "packet_created",
            packet_id=packet["packet_id"],
            metadata={"created_at": packet["created_at"]},
        )
        assignment = resolve_review_assignment(packet, self.policy)
        self.ledger.append(
            "review_assigned",
            packet_id=packet["packet_id"],
            metadata=assignment,
        )
        if packet["review_request"].get("akta_admissibility") == "no_review_needed":
            self.ledger.append(
                "false_review_trigger",
                packet_id=packet["packet_id"],
                metadata={"reason": "Packet created despite no_review_needed admissibility"},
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
    ) -> dict[str, Any]:
        if not isinstance(reviewer, dict):
            with Path(reviewer).open(encoding="utf-8") as fh:
                reviewer_data = json.load(fh)
        else:
            reviewer_data = reviewer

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
        self._decision_engine.validate(result)
        self.ledger.append(
            "decision_submitted",
            actor_id=reviewer_data.get("reviewer_id"),
            reviewer_role=reviewer_data.get("role"),
            packet_id=packet["packet_id"],
            decision_id=result["decision_id"],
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
    ) -> dict[str, Any]:
        reviewer_data = dict(reviewer)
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
        self.ledger.append(
            "decision_submitted",
            actor_id=reviewer_data.get("reviewer_id"),
            reviewer_role=reviewer_data.get("role"),
            packet_id=packet["packet_id"],
            decision_id=result["decision_id"],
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
            metadata={"session_id": session.session_id, "replace_vote": replace_vote},
        )
        return result

    def _finalize_grant_provenance(
        self,
        grant: dict[str, Any],
        decision: dict[str, Any],
        *,
        signing_provider: str | None = None,
    ) -> dict[str, Any]:
        """Copy identity/signing assurance from decision into grant provenance."""
        from scope.hash import attach_hash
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
        provenance.setdefault("authority_checks", dec_prov.get("authority_checks") or {})
        provenance["signing_assurance_level"] = sal
        grant["provenance"] = provenance
        return attach_hash(grant, "grant_hash")

    def issue_grant_from_session(
        self,
        session: ReviewSession,
        packet: dict[str, Any],
        decisions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        from scope.identity_assurance import enforce_production_identity
        from scope.session_provenance import aggregate_session_grant_provenance

        resolution = session.resolve()
        from scope.hash import attach_hash, compute_hash

        resolution["resolution_hash"] = compute_hash(resolution)
        first_id = resolution["contributing_decisions"][0]
        primary = next(d for d in decisions if d["decision_id"] == first_id)
        enforce_production_identity(primary)
        merged = dict(primary)
        merged["decision"] = dict(primary.get("decision") or {})
        merged["decision"]["approved_scope"] = resolution["approved_scope"]
        if resolution.get("authorization_envelope"):
            merged["decision"]["authorization_envelope"] = resolution["authorization_envelope"]
        merged["session_resolution"] = resolution
        contributing_signatures = []
        contributing_decisions: list[dict[str, Any]] = []
        for decision in decisions:
            if decision["decision_id"] in resolution["contributing_decisions"]:
                contributing_decisions.append(decision)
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

        from scope.config import is_production_mode
        from scope.decision_verification import VerifiedDecision, verify_decision_for_grant
        from scope.errors import GrantValidationError
        from scope.ids import utc_now_iso
        from scope.signing_assurance import SAL0

        if primary.get("decision_signature"):
            verified_primary = verify_decision_for_grant(
                primary,
                packet,
                self.policy,
                provider_name=None,
            )
            # Merge resolved scope onto a verified base without re-running crypto on mutated hash.
            verified = VerifiedDecision(
                decision={
                    **verified_primary.as_dict(),
                    "decision": merged["decision"],
                    "session_resolution": resolution,
                },
                verification_timestamp=verified_primary.verification_timestamp,
                computed_signing_assurance_level=verified_primary.computed_signing_assurance_level,
                public_key_ref=verified_primary.public_key_ref,
                reviewer_id=verified_primary.reviewer_id,
                steps_completed=verified_primary.steps_completed + ("session_scope_merge",),
            )
        elif is_production_mode():
            raise GrantValidationError(
                "Production mode requires cryptographically verified signed decisions"
            )
        else:
            verified = VerifiedDecision(
                decision=merged,
                verification_timestamp=utc_now_iso(),
                computed_signing_assurance_level=SAL0,
                public_key_ref=str(primary.get("reviewer_public_key_ref") or ""),
                reviewer_id=str((primary.get("reviewer") or {}).get("reviewer_id") or ""),
                steps_completed=("dev_unsigned_acceptance",),
            )

        grant = self._grant_engine.issue(
            packet,
            verified,
            contributing_signatures=contributing_signatures,
        )
        enforce_production_identity(primary)
        grant = self._finalize_grant_provenance(grant, merged)
        session_provenance = aggregate_session_grant_provenance(session, contributing_decisions)
        provenance = dict(grant.get("provenance") or {})
        provenance.update(session_provenance)
        grant["provenance"] = provenance
        source = dict(grant.get("source") or {})
        source["session_id"] = session.session_id
        source["contributing_decision_ids"] = list(resolution["contributing_decisions"])
        source["quorum_policy_hash"] = session_provenance["quorum_policy_hash"]
        source["resolution_hash"] = resolution["resolution_hash"]
        grant["source"] = source
        grant = attach_hash(grant, "grant_hash")
        self._grant_engine.validate(grant)
        akta_blocked = packet.get("akta_constraints", {}).get("blocked_tools", [])
        grant_blocked = grant.get("authorization", {}).get("blocked_tools", [])
        preserved = all(tool in grant_blocked for tool in akta_blocked)
        self.ledger.append(
            "grant_issued",
            packet_id=packet["packet_id"],
            decision_id=merged["decision_id"],
            grant_id=grant["grant_id"],
            metadata={
                "scientific_action_type": packet["review_request"]["scientific_action_type"],
                "residual_blocks_preserved": preserved,
                "session_id": session.session_id,
            },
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
        from scope.signing_assurance import SAL0

        if not decision.get("decision_signature"):
            if is_production_mode():
                raise GrantValidationError(
                    "Production mode requires a cryptographically verified signed decision"
                )
            # Development-only path: explicit VerifiedDecision without crypto (SAL0).
            enforce_production_identity(decision)
            verified = VerifiedDecision(
                decision=dict(decision),
                verification_timestamp=utc_now_iso(),
                computed_signing_assurance_level=SAL0,
                public_key_ref=str(decision.get("reviewer_public_key_ref") or ""),
                reviewer_id=str((decision.get("reviewer") or {}).get("reviewer_id") or ""),
                steps_completed=("dev_unsigned_acceptance",),
            )
        else:
            enforce_production_identity(decision)
            verified = verify_decision_for_grant(
                decision,
                packet,
                self.policy,
                schema=load_schema("scope_decision.schema.json"),
                provider_name=signing_provider,
            )

        approved_scope = decision.get("decision", {}).get("approved_scope")
        grant = self._grant_engine.issue(
            packet,
            verified,
            constraints=constraints,
            issuer_signer=issuer_signer,
        )
        grant = self._finalize_grant_provenance(
            grant, decision, signing_provider=signing_provider
        )
        # Prefer computed SAL from verification over any stored decision field
        provenance = dict(grant.get("provenance") or {})
        provenance["signing_assurance_level"] = verified.computed_signing_assurance_level
        provenance["verification_timestamp"] = verified.verification_timestamp
        grant["provenance"] = provenance
        from scope.hash import attach_hash

        grant = attach_hash(grant, "grant_hash")
        self._grant_engine.validate(grant)

        akta_blocked = packet.get("akta_constraints", {}).get("blocked_tools", [])
        grant_blocked = grant.get("authorization", {}).get("blocked_tools", [])
        preserved = all(tool in grant_blocked for tool in akta_blocked)
        self.ledger.append(
            "grant_issued",
            packet_id=packet["packet_id"],
            decision_id=decision["decision_id"],
            grant_id=grant["grant_id"],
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
        event = self.ledger.append(
            "grant_revoked",
            grant_id=grant_id,
            metadata=metadata,
        )
        return event

    def grant_status(self, grant_id: str) -> dict[str, Any]:
        return self.ledger.grant_status(grant_id)

    def check_grant(
        self,
        grant: dict[str, Any],
        requested_tool: str,
        context: dict[str, Any] | None = None,
    ) -> bool:
        result = self.check_grant_detailed(grant, requested_tool, context)
        return bool(result["allowed"])

    def check_grant_detailed(
        self,
        grant: dict[str, Any],
        requested_tool: str,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        grant_id = grant["grant_id"]
        ledger_used = self.ledger.grant_used(grant_id)
        ledger_revoked = self.ledger.grant_revoked(grant_id)

        ok, reason, code = self._grant_engine.check(
            grant,
            requested_tool,
            context,
            ledger_used=ledger_used,
            ledger_revoked=ledger_revoked,
        )
        if not ok:
            from scope.expiration import is_expired

            if ledger_revoked:
                pass
            elif ledger_used and grant.get("constraints", {}).get("single_use"):
                self.ledger.append(
                    "grant_expired",
                    grant_id=grant_id,
                    metadata={
                        "reason": "Single-use grant already consumed per ledger",
                        "requested_tool": requested_tool,
                        "post_approval_failure": True,
                    },
                )
            elif is_expired(grant, context, used=ledger_used):
                self.ledger.append(
                    "grant_expired",
                    grant_id=grant_id,
                    metadata={
                        "reason": reason or "Grant expired after context change.",
                        "requested_tool": requested_tool,
                        "scientific_action_type": grant.get("authorization", {}).get(
                            "approved_actions", ["unknown"]
                        )[0],
                        "post_approval_failure": True,
                    },
                )
            else:
                self.ledger.append(
                    "runtime_scope_violation_attempted",
                    grant_id=grant_id,
                    metadata={
                        "reason": reason or f"Tool '{requested_tool}' not allowed by grant.",
                        "requested_tool": requested_tool,
                    },
                )
        else:
            self.ledger.append(
                "grant_used",
                grant_id=grant_id,
                metadata={"requested_tool": requested_tool},
            )
        return {"allowed": ok, "reason": reason, "code": code if not ok else "allowed"}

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

        prepared = dict(decision)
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
        return attach_signature(
            grant,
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
        return verify_artifact_signature(
            grant, verifier, hash_field="grant_hash", signature_field="grant_signature"
        )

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
    ) -> dict[str, Any]:
        """Record a confirmed runtime scope violation for quality metrics."""
        return self.ledger.append(
            "runtime_scope_violation",
            grant_id=grant_id,
            metadata={"requested_tool": tool, "reason": reason, "confirmed": True},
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
