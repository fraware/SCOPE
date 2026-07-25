"""SCOPE Grant issuance and enforcement."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from scope.authorization_envelope import (
    AuthorizationEnvelope,
    envelope_from_legacy_scope,
    schema_provenance_fields,
)
from scope.config import is_production_mode, require_signatures
from scope.decision_verification import VerifiedDecision, require_verified_decision
from scope.errors import GrantValidationError, PacketValidationError
from scope.expiration import check_expiration
from scope.grant_finalizer import GrantDraft
from scope.grant_profiles import validate_grant_against_profile
from scope.ids import new_grant_id
from scope.policy import PolicyStore
from scope.scopes import allowed_tools_for_scope, blocked_tools_for_scope, validate_scope


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class GrantEngine:
    def __init__(self, policy: PolicyStore, schema: dict[str, Any] | None = None) -> None:
        self.policy = policy
        self.schema = schema

    def issue(
        self,
        packet: dict[str, Any],
        verified_decision: VerifiedDecision | Any,
        *,
        constraints: dict[str, Any] | None = None,
        contributing_signatures: list[dict[str, Any]] | None = None,
        issuer_identity: str | None = None,
    ) -> GrantDraft:
        """
        Assemble an unsigned grant draft from a cryptographically verified decision.

        Hashing and signing happen only in ``finalize_and_sign_grant``.
        ``verified_decision`` must be a ``VerifiedDecision``.
        """
        verified = require_verified_decision(verified_decision)
        decision = verified.as_dict()

        from scope.packet_finalizer import require_frozen_packet

        try:
            require_frozen_packet(packet, context="grant issuance")
        except PacketValidationError as exc:
            raise GrantValidationError(str(exc)) from exc
        if is_production_mode():
            from scope.packet_finalizer import require_action_chain_id

            try:
                require_action_chain_id(packet, context="production grant")
            except PacketValidationError as exc:
                raise GrantValidationError(str(exc)) from exc

        from scope.review_mode import enforce_review_mode_for_grant

        decision_type = decision["decision"]["type"]
        if not self.policy.is_approval_decision(decision_type):
            raise GrantValidationError(
                f"Cannot issue grant for non-approval decision: {decision_type}"
            )

        body = decision["decision"]
        envelope_raw = body.get("approved_authorization_envelope") or body.get(
            "authorization_envelope"
        )
        approved_scope = body.get("approved_scope")

        if envelope_raw:
            envelope = AuthorizationEnvelope.from_dict(dict(envelope_raw))
        elif approved_scope:
            if is_production_mode():
                raise GrantValidationError(
                    "Production grants require authorization_envelope; "
                    "approved_scope alone cannot authorize"
                )
            validate_scope(approved_scope, self.policy)
            envelope = envelope_from_legacy_scope(
                approved_scope,
                allowed_tools=allowed_tools_for_scope(approved_scope, self.policy),
                blocked_tools=blocked_tools_for_scope(approved_scope, self.policy),
            )
        else:
            raise GrantValidationError(
                "Grant issuance requires approved_authorization_envelope"
            )

        enforce_review_mode_for_grant(
            packet=packet,
            decision=decision,
            envelope=envelope.to_dict(),
            policy_dir=self.policy.policy_dir,
        )

        if envelope_raw is not None and "allowed_tools" not in dict(envelope_raw):
            raise GrantValidationError(
                "absent allowed_tools is invalid; use [] for deny-all"
            )
        # Empty allowlist is deny-all; never refill from legacy scope policy.
        allowed = list(envelope.allowed_tools)
        blocked = list(envelope.blocked_tools)
        if approved_scope:
            blocked = sorted(
                set(blocked) | set(blocked_tools_for_scope(approved_scope, self.policy))
            )
        akta_blocked = packet.get("akta_constraints", {}).get("blocked_tools", [])
        merged_blocked = sorted(set(blocked) | set(akta_blocked))
        allowed = [t for t in allowed if t not in merged_blocked]

        ctx = packet.get("scientific_context", {})
        extra = constraints or {}

        from scope._version import __version__
        from scope.grant_hardening import (
            assert_no_scope_expansion,
            bind_artifact_digests_from_packet,
            normalize_usage_budget,
            require_absolute_expiration,
            require_institutional_environment,
            revocation_provenance_fields,
        )
        from scope.trust_manifest import build_authorization_manifest, provenance_from_manifest

        # P0-10 partial (while touching grants): never fabricate project/protocol defaults.
        protocol_version = (
            extra.get("protocol_version")
            or envelope.target.get("protocol_version")
            or ctx.get("protocol_version")
        )
        project_id = (
            extra.get("project_id")
            or envelope.environment.get("project_id")
            or ctx.get("project_id")
        )
        tenant_id = (
            extra.get("tenant_id")
            or envelope.environment.get("tenant_id")
            or ctx.get("tenant_id")
            or packet.get("tenant_id")
        )
        institution_id = (
            extra.get("institution_id")
            or envelope.environment.get("institution_id")
            or ctx.get("institution_id")
            or packet.get("institution_id")
        )
        protocol_id = (
            extra.get("protocol_id")
            or envelope.target.get("protocol_id")
            or ctx.get("protocol_id")
            or protocol_version
        )
        # Bind environment onto the envelope when resolved from packet/context
        # (never invent missing institution/tenant/project values).
        env_bound = dict(envelope.environment)
        if tenant_id and not env_bound.get("tenant_id"):
            env_bound["tenant_id"] = tenant_id
        if project_id and not env_bound.get("project_id"):
            env_bound["project_id"] = project_id
        if institution_id and not env_bound.get("institution_id"):
            env_bound["institution_id"] = institution_id
        envelope.environment = env_bound

        issuance_context = {
            "tenant_id": tenant_id,
            "project_id": project_id,
            "institution_id": institution_id,
            "protocol_id": protocol_id,
            "protocol_version": protocol_version,
            "queue_id": extra.get("queue_id")
            or envelope.target.get("queue_id")
            or ctx.get("queue_id"),
        }
        # Fail closed on the former fabricated defaults.
        missing_defaults = [
            key
            for key in ("project_id", "protocol_version")
            if not issuance_context.get(key)
        ]
        if missing_defaults:
            raise GrantValidationError(
                "insufficient_review_context: missing " + ", ".join(missing_defaults)
            )

        institutional_path = is_production_mode()
        if institutional_path:
            require_institutional_environment(
                envelope.environment,
                context="production grant",
            )

        display_scope = approved_scope or f"{envelope.family}:{envelope.operation}"
        issued_envelope_dict = envelope.to_dict()
        if envelope_raw is not None:
            assert_no_scope_expansion(
                approved_envelope=dict(envelope_raw),
                issued_envelope=issued_envelope_dict,
                issued_allowed_tools=allowed,
            )
        auth: dict[str, Any] = {
            "authorization_envelope": issued_envelope_dict,
            "approved_scope": display_scope,
            "approved_actions": [packet["review_request"]["scientific_action_type"]],
            "allowed_tools": allowed,
            "blocked_tools": merged_blocked,
        }
        max_resp = (
            envelope.responsibility_ceiling
            or packet["review_request"].get("responsibility_level")
        )
        if max_resp:
            auth["max_responsibility_level"] = max_resp

        manifest = build_authorization_manifest(self.policy.policy_dir)
        manifest_prov = provenance_from_manifest(manifest)

        # Normalize expiration triggers into expires_after (list of event names).
        dec_exp = decision.get("expiration") or {}
        triggers: list[str] = list(envelope.expiration.get("expires_after") or [])
        expires_on = dec_exp.get("expires_on")
        if isinstance(expires_on, list):
            triggers.extend(str(t) for t in expires_on)
        elif isinstance(expires_on, str) and expires_on:
            triggers.append(expires_on)
        if not triggers and display_scope in set(self.policy.scope_hierarchy):
            default_exp = self.policy.get_default_expiration(display_scope)
            if isinstance(default_exp, list):
                triggers.extend(str(t) for t in default_exp)
            elif default_exp:
                triggers.append(str(default_exp))
        triggers = sorted(set(triggers))

        packet_source = packet.get("source") or {}
        # Copy upstream AKTA hashes; never re-canonicalize foreign artifacts.
        def _upstream_hash(*keys: str) -> str | None:
            for key in keys:
                for blob in (packet_source, packet, decision, ctx, extra):
                    if isinstance(blob, dict) and blob.get(key):
                        return str(blob[key])
            return None

        def _require_hash(label: str, value: str | None) -> str:
            if not value or not str(value).startswith("sha256:"):
                raise GrantValidationError(
                    f"insufficient_review_context: missing or invalid {label}"
                )
            return str(value)

        source_block: dict[str, Any] = {
            "packet_id": packet["packet_id"],
            "packet_hash": _require_hash(
                "packet_hash",
                _upstream_hash("packet_hash") or packet.get("packet_hash"),
            ),
            "decision_id": decision["decision_id"],
            "decision_hash": _require_hash(
                "decision_hash",
                _upstream_hash("decision_hash") or decision.get("decision_hash"),
            ),
            "akta_record_id": packet_source.get("akta_record_id")
            or packet["source"]["akta_record_id"],
            "akta_record_hash": _require_hash(
                "akta_record_hash",
                _upstream_hash("akta_record_hash", "record_hash"),
            ),
            "review_trigger_id": packet_source.get("review_trigger_id")
            or packet.get("review_trigger_id")
            or _upstream_hash("review_trigger_id")
            or packet_source.get("trigger_id"),
            "review_trigger_hash": _require_hash(
                "review_trigger_hash",
                _upstream_hash("review_trigger_hash", "trigger_hash"),
            ),
            "decision_signature_refs": [
                {
                    "decision_id": decision["decision_id"],
                    "decision_signature": decision.get("decision_signature"),
                    "reviewer_public_key_ref": decision.get("reviewer_public_key_ref"),
                    "signed_payload_hash": decision.get("signed_payload_hash"),
                }
            ],
        }
        if not source_block.get("review_trigger_id"):
            raise GrantValidationError(
                "insufficient_review_context: missing review_trigger_id"
            )

        chain_id = (
            packet.get("action_chain_id")
            or decision.get("action_chain_id")
            or packet_source.get("action_chain_id")
        )
        if not chain_id:
            raise GrantValidationError(
                "insufficient_review_context: action_chain_id required on grant source"
            )
        source_block["action_chain_id"] = str(chain_id)
        source_block["artifact_digests"] = bind_artifact_digests_from_packet(packet)

        vsa_id = packet_source.get("vsa_evidence_bundle_id")
        vsa_hash = packet_source.get("vsa_evidence_bundle_hash")
        if (packet.get("review_artifacts") or {}).get("vsa_report") is not None:
            if not vsa_id or not (
                isinstance(vsa_hash, str) and vsa_hash.startswith("sha256:")
            ):
                raise GrantValidationError(
                    "insufficient_review_context: VSA present on packet requires "
                    "source.vsa_evidence_bundle_id and vsa_evidence_bundle_hash"
                )
            source_block["vsa_evidence_bundle_id"] = str(vsa_id)
            source_block["vsa_evidence_bundle_hash"] = str(vsa_hash)
        elif vsa_id and vsa_hash:
            source_block["vsa_evidence_bundle_id"] = str(vsa_id)
            source_block["vsa_evidence_bundle_hash"] = str(vsa_hash)

        single_use = (
            envelope.cardinality.get("mode") == "single"
            or display_scope
            in ("single_validation_run_draft", "robot_queue_submission")
        )
        usage_budget = normalize_usage_budget(
            explicit=extra.get("usage_budget"),
            cardinality=envelope.cardinality,
            single_use=single_use,
        )

        abs_exp = envelope.expiration.get("absolute_expiration") or dec_exp.get(
            "absolute_expiration"
        )
        if institutional_path:
            abs_exp = require_absolute_expiration(
                {"absolute_expiration": abs_exp},
                context="production grant",
            )

        revoke_fields = revocation_provenance_fields(self.policy.policy_dir)

        constraints_body: dict[str, Any] = {
            "single_use": single_use,
            **(
                {"project_id": issuance_context["project_id"]}
                if issuance_context.get("project_id")
                else {}
            ),
            **(
                {"tenant_id": issuance_context["tenant_id"]}
                if issuance_context.get("tenant_id")
                else {}
            ),
            **(
                {"institution_id": issuance_context["institution_id"]}
                if issuance_context.get("institution_id")
                else {}
            ),
            **(
                {"protocol_version": issuance_context["protocol_version"]}
                if issuance_context.get("protocol_version")
                else {}
            ),
            "domain_overlay": envelope.environment.get("domain_overlay")
            or ctx.get("domain_overlay"),
            "model_version": ctx.get("model_version"),
            "tool_registry_version": ctx.get("tool_registry_version"),
            "evidence_state": ctx.get("evidence_state"),
            "validation_status": ctx.get("validation_status"),
            "requires_recording": True,
            "requires_pf_core_trace": True,
            **dict(envelope.constraints),
        }
        if usage_budget is not None:
            constraints_body["usage_budget"] = usage_budget
        # Cardinality remains primary; keep maximum_uses on envelope as-is.
        if (
            envelope.cardinality.get("maximum_uses") is None
            and single_use
        ):
            card = dict(envelope.cardinality)
            card.setdefault("maximum_uses", 1)
            envelope.cardinality = card
            auth["authorization_envelope"] = envelope.to_dict()

        grant: dict[str, Any] = {
            "grant_id": new_grant_id(),
            "grant_version": __version__,
            "created_at": _utc_now(),
            **schema_provenance_fields(),
            "source": source_block,
            "authorization": auth,
            "constraints": constraints_body,
            "expiration": {
                "expires_after": triggers,
                "absolute_expiration": abs_exp,
                "expires_on": expires_on or triggers,
            },
            "provenance": {
                "scope_policy_version": self.policy.version,
                "scope_policy_hash": self.policy.policy_hash,
                "akta_policy_hash": extra.get("akta_policy_hash"),
                "reviewer_role_policy_hash": self.policy.policy_hash,
                "reviewer_key_registry_version": self.policy.reviewer_key_registry_version,
                "reviewer_key_registry_hash": self.policy.reviewer_key_registry_hash,
                "scope_trust_root_hash": manifest_prov["scope_trust_root_hash"],
                "signing_assurance_level": verified.verified_signing_assurance,
                "verification_timestamp": verified.verification_timestamp,
                "verified_reviewer_id": verified.verified_reviewer_id,
                "verified_identity_assurance": verified.verified_identity_assurance,
                "verified_key_id": verified.verified_key_id,
                "verified_packet_hash": verified.verified_packet_hash,
                "verified_policy_manifest_hash": verified.verified_policy_manifest_hash,
                **revoke_fields,
                **schema_provenance_fields(),
                **{k: v for k, v in manifest_prov.items() if v is not None},
            },
            "issuer": {
                "issuer_identity": issuer_identity or "scope-authorization-service",
                "issuer_key_id": None,
            },
        }
        if contributing_signatures:
            grant["contributing_signatures"] = contributing_signatures
            grant["source"]["decision_signature_refs"] = [
                {
                    "decision_id": e.get("decision_id"),
                    "decision_signature": e.get("decision_signature"),
                    "reviewer_public_key_ref": e.get("reviewer_public_key_ref"),
                    "signed_payload_hash": e.get("signed_payload_hash"),
                }
                for e in contributing_signatures
            ]

        if require_signatures() and not decision.get("decision_signature"):
            raise GrantValidationError(
                "Production mode requires signed decision before grant issue"
            )

        return GrantDraft(body=grant)

    def check(
        self,
        grant: dict[str, Any],
        requested_tool: str,
        context: dict[str, Any] | None = None,
        *,
        ledger_used: bool = False,
        ledger_revoked: bool = False,
    ) -> tuple[bool, str | None, str | None]:
        context = context or {}
        if ledger_revoked:
            return False, "Grant revoked per ledger", "grant_revoked"
        used = ledger_used or context.get("grant_used", False)
        try:
            check_expiration(grant, context, used=used)
        except Exception as exc:
            return False, str(exc), "grant_expired"

        auth = grant.get("authorization", {})
        if requested_tool in auth.get("blocked_tools", []):
            return False, f"Tool '{requested_tool}' is blocked by grant", "tool_blocked"
        allowed = auth.get("allowed_tools", [])
        if requested_tool not in allowed and "*" not in allowed:
            return False, f"Tool '{requested_tool}' not in allowed tools", "tool_not_allowed"
        return True, None, None

    def validate(self, grant: dict[str, Any], *, profile: str | None = None) -> None:
        validate_grant_against_profile(
            dict(grant),
            profile=profile,  # type: ignore[arg-type]
        )
