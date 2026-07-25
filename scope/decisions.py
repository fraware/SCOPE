"""SCOPE Decision submission and validation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import jsonschema

from scope.authorization_envelope import (
    AuthorizationEnvelope,
    envelope_difference,
    legacy_scope_for_envelope,
    schema_provenance_fields,
)
from scope.config import is_production_mode
from scope.errors import DecisionValidationError, RoleValidationError, ScopeValidationError
from scope.hash import attach_hash
from scope.ids import new_decision_id as _new_decision_id
from scope.policy import PolicyStore
from scope.roles import (
    reviewer_info,
    validate_reviewer_for_action,
    validate_reviewer_for_scope,
    validate_single_decision_allowed,
)
from scope.scopes import (
    envelope_contains,
    envelope_for_scope,
    envelope_is_narrower,
    is_stronger,
    resolve_requested_scope_from_tool,
    scope_rank,
    validate_approval_not_overbroad,
    validate_scope,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _institutional_profile() -> bool:
    import os

    value = os.environ.get("SCOPE_REQUIRE_LIVE_CONTRACTS", "").lower()
    return value in ("1", "true", "yes", "institutional")


class DecisionEngine:
    def __init__(self, policy: PolicyStore, schema: dict[str, Any] | None = None) -> None:
        self.policy = policy
        self.schema = schema

    def submit(
        self,
        packet: dict[str, Any],
        reviewer: dict[str, Any],
        decision_input: dict[str, Any],
        *,
        skip_co_review: bool = False,
        session_mode: bool = False,
        allowed_veto_roles: list[str] | None = None,
    ) -> dict[str, Any]:
        action_type = packet["review_request"]["scientific_action_type"]
        domain_overlay = packet.get("scientific_context", {}).get("domain_overlay")
        decision_type = decision_input["type"]
        allowed = self.policy.allowed_decisions(action_type)
        if decision_type not in allowed:
            raise DecisionValidationError(
                f"Decision type '{decision_type}' not allowed for {action_type}"
            )

        if not skip_co_review and not session_mode:
            validate_single_decision_allowed(
                action_type, self.policy, domain_overlay=domain_overlay
            )
            self._reject_legacy_co_reviewers(action_type, decision_input)

        rev = reviewer_info(reviewer, self.policy)
        required_roles = packet["review_request"]["required_review_roles"]
        try:
            validate_reviewer_for_action(
                rev["role"],
                action_type,
                self.policy,
                required_roles=required_roles,
                domain_overlay=domain_overlay,
            )
        except RoleValidationError:
            if not (
                allowed_veto_roles
                and rev["role"] in allowed_veto_roles
                and decision_type == "reject"
            ):
                raise

        from scope.reviewer_independence import attach_independence_to_reviewer

        rev = attach_independence_to_reviewer(
            rev,
            packet=packet,
            decided_at=_utc_now(),
        )

        decision_body: dict[str, Any] = {
            "type": decision_type,
            "rationale": decision_input.get("rationale", ""),
        }

        if self.policy.is_approval_decision(decision_type):
            approved_env, approved_scope, requested_env = self._resolve_approval_envelopes(
                packet, decision_input, rev, session_mode=session_mode
            )
            decision_body["approved_authorization_envelope"] = approved_env.to_dict()
            decision_body["approved_scope"] = approved_scope
            decision_body["rejected_scope"] = decision_input.get(
                "rejected_scope",
                self._default_rejected_capabilities(approved_env, requested_env, packet),
            )
            if decision_input.get("required_modifications"):
                decision_body["required_modifications"] = decision_input[
                    "required_modifications"
                ]
            if requested_env is not None:
                decision_body["requested_authorization_envelope"] = requested_env.to_dict()
                decision_body["envelope_difference"] = envelope_difference(
                    requested_env, approved_env
                )

        decision: dict[str, Any] = {
            "decision_id": _new_decision_id(),
            "packet_id": packet["packet_id"],
            "decided_at": _utc_now(),
            "reviewer": rev,
            "decision": decision_body,
            "confidence": {
                "reviewer_confidence": decision_input.get("reviewer_confidence", 0.5),
                "requires_second_review": decision_input.get("requires_second_review", False),
            },
            **schema_provenance_fields(),
        }
        chain_id = packet.get("action_chain_id")
        if chain_id:
            decision["action_chain_id"] = chain_id
        decision["source"] = {
            "packet_id": packet["packet_id"],
            "packet_hash": packet.get("packet_hash"),
            **(
                {"action_chain_id": chain_id}
                if chain_id
                else {}
            ),
        }

        if is_production_mode():
            from scope.packet_finalizer import require_action_chain_id

            require_action_chain_id(packet, context="production decision")
            decision["action_chain_id"] = packet["action_chain_id"]
            decision["source"]["action_chain_id"] = packet["action_chain_id"]

        review_mode = packet.get("review_mode") or (
            packet.get("review_request") or {}
        ).get("review_mode")
        if not review_mode:
            from scope.review_mode import resolve_review_mode

            review_mode = resolve_review_mode(packet=packet)
        if review_mode:
            decision["review_mode"] = review_mode

        from scope.review_mode import (
            enforce_mode2_blinding,
            label_decision_authorization_status,
        )

        if review_mode:
            enforce_mode2_blinding(decision, mode=str(review_mode))
            label_decision_authorization_status(decision, mode=str(review_mode))

        if self.policy.is_approval_decision(decision_type):
            env = AuthorizationEnvelope.from_dict(
                decision_body["approved_authorization_envelope"]
            )
            decision["expiration"] = decision_input.get(
                "expiration",
                {
                    "mode": "event_based",
                    "expires_on": self.policy.get_default_expiration(
                        decision_body["approved_scope"]
                    ),
                    **{k: v for k, v in env.expiration.items() if v is not None},
                },
            )

        decision = attach_hash(decision, "decision_hash")
        decision["provenance"] = {
            "scope_policy_version": self.policy.version,
            "scope_policy_hash": self.policy.policy_hash,
            "reviewer_key_registry_version": self.policy.reviewer_key_registry_version,
            "reviewer_key_registry_hash": self.policy.reviewer_key_registry_hash,
            "scope_trust_root_hash": self.policy.scope_trust_root_hash,
            **schema_provenance_fields(),
        }
        sig_fields = (
            "decision_signature",
            "reviewer_public_key_ref",
            "signature_algorithm",
            "signed_payload_hash",
        )
        for field in sig_fields:
            if decision_input.get(field):
                decision[field] = decision_input[field]

        if is_production_mode() and not decision.get("decision_signature"):
            decision["signature_required"] = True

        return decision

    def _resolve_approval_envelopes(
        self,
        packet: dict[str, Any],
        decision_input: dict[str, Any],
        rev: dict[str, Any],
        *,
        session_mode: bool,
    ) -> tuple[AuthorizationEnvelope, str, AuthorizationEnvelope | None]:
        ctx = packet.get("scientific_context") or {}
        default_env = {
            k: ctx[k]
            for k in ("project_id", "domain_overlay", "tenant_id", "deployment_id")
            if ctx.get(k)
        }
        default_target: dict[str, Any] = {}
        if ctx.get("protocol_id") or ctx.get("protocol_version"):
            default_target = {"type": "protocol"}
            if ctx.get("protocol_id"):
                default_target["protocol_id"] = ctx["protocol_id"]
            if ctx.get("protocol_version"):
                default_target["protocol_version"] = ctx["protocol_version"]

        raw_approved = decision_input.get("approved_authorization_envelope")
        approved_scope = decision_input.get("approved_scope")
        production_like = is_production_mode() or _institutional_profile()

        if raw_approved:
            approved_env = AuthorizationEnvelope.from_dict(dict(raw_approved))
            if not approved_env.environment and default_env:
                approved_env.environment = dict(default_env)
            if not approved_env.target and default_target:
                approved_env.target = dict(default_target)
            approved_scope = approved_scope or legacy_scope_for_envelope(approved_env)
            if not approved_scope:
                approved_scope = f"{approved_env.family}:{approved_env.operation}"
        elif approved_scope:
            if production_like:
                raise DecisionValidationError(
                    "Production/institutional approvals require "
                    "approved_authorization_envelope; approved_scope alone is forbidden"
                )
            validate_scope(str(approved_scope), self.policy)
            approved_env = envelope_for_scope(
                str(approved_scope),
                self.policy,
                target=default_target or None,
                environment=default_env or None,
                expiration=decision_input.get("expiration"),
            )
        else:
            raise DecisionValidationError(
                "Approval decisions require approved_authorization_envelope "
                "(or deprecated approved_scope outside production)"
            )

        self._validate_reviewer_envelope_authority(rev["role"], approved_env, session_mode)

        requested_scope = self._resolve_requested_scope(packet, decision_input)
        requested_tool = packet["review_request"].get("requested_tool")
        raw_requested = (
            decision_input.get("requested_authorization_envelope")
            or packet["review_request"].get("requested_authorization_envelope")
        )
        requested_env: AuthorizationEnvelope | None = None
        if raw_requested:
            requested_env = AuthorizationEnvelope.from_dict(dict(raw_requested))
        elif requested_scope:
            requested_env = envelope_for_scope(
                str(requested_scope),
                self.policy,
                target=default_target or None,
                environment=default_env or None,
            )

        if approved_scope and approved_scope in set(self.policy.scope_hierarchy):
            self._validate_unknown_scope_approval(
                str(approved_scope), requested_scope, rev["role"], packet
            )

        if not session_mode and requested_env is not None:
            if approved_env.family != requested_env.family:
                raise ScopeValidationError(
                    f"Approved envelope family '{approved_env.family}' is incomparable to "
                    f"requested '{requested_env.family}'"
                )
            if not envelope_contains(requested_env, approved_env):
                if not envelope_is_narrower(approved_env, requested_env):
                    raise ScopeValidationError(
                        "Approved authorization envelope is not equal to or narrower "
                        "than the requested envelope"
                    )
            if approved_scope and requested_scope:
                validate_approval_not_overbroad(
                    str(approved_scope),
                    requested_scope,
                    requested_tool,
                    self.policy,
                )
                if is_stronger(str(approved_scope), requested_scope, self.policy):
                    raise ScopeValidationError(
                        f"Overbroad approval: '{approved_scope}' exceeds requested "
                        f"'{requested_scope}'"
                    )

        return approved_env, str(approved_scope), requested_env

    def _validate_reviewer_envelope_authority(
        self, role: str, envelope: AuthorizationEnvelope, session_mode: bool
    ) -> None:
        role_def = self.policy.reviewer_roles.get(role) or {}
        families = role_def.get("can_approve_families")
        if families is not None and envelope.family not in families:
            raise RoleValidationError(
                f"Role '{role}' cannot approve family '{envelope.family}'"
            )
        operations = role_def.get("can_approve_operations") or {}
        if envelope.family in operations:
            allowed_ops = operations[envelope.family]
            if envelope.operation not in allowed_ops:
                raise RoleValidationError(
                    f"Role '{role}' cannot approve operation '{envelope.operation}' "
                    f"in family '{envelope.family}'"
                )
        legacy = legacy_scope_for_envelope(envelope)
        if legacy and legacy in set(self.policy.scope_hierarchy):
            validate_reviewer_for_scope(
                role, legacy, self.policy, session_mode=session_mode
            )

    def _resolve_requested_scope(
        self, packet: dict[str, Any], decision_input: dict[str, Any]
    ) -> str | None:
        review_request = packet["review_request"]
        if decision_input.get("manual_requested_scope"):
            scope = str(decision_input["manual_requested_scope"])
            validate_scope(scope, self.policy)
            review_request["requested_scope"] = scope
            review_request["scope_inference_source"] = "manual_override"
            return scope
        explicit = review_request.get("requested_scope")
        if explicit:
            return str(explicit)
        tool = review_request.get("requested_tool")
        inferred = resolve_requested_scope_from_tool(tool, self.policy) if tool else None
        return str(inferred) if inferred else None

    def _validate_unknown_scope_approval(
        self,
        approved_scope: str,
        requested_scope: str | None,
        role: str,
        packet: dict[str, Any],
    ) -> None:
        inference = packet["review_request"].get("scope_inference_source", "unknown")
        if requested_scope or inference != "unknown":
            return
        clarification_rank = scope_rank("clarification_only", self.policy)
        if scope_rank(approved_scope, self.policy) <= clarification_rank:
            return
        if role == "system_owner":
            return
        raise ScopeValidationError(
            "Cannot approve scope stronger than clarification_only when requested scope is unknown"
        )

    def _reject_legacy_co_reviewers(
        self, action_type: str, decision_input: dict[str, Any]
    ) -> None:
        if decision_input.get("co_reviewers"):
            entry = self.policy.role_matrix.get(action_type, {})
            required = entry.get("required_roles", [])
            if entry.get("require_all") and len(required) > 1:
                raise DecisionValidationError(
                    "co_reviewers is not supported for multi-role require_all actions. "
                    "Use 'scope review session' to collect votes from all required roles."
                )

    def _default_rejected_capabilities(
        self,
        approved_env: AuthorizationEnvelope,
        requested_env: AuthorizationEnvelope | None,
        packet: dict[str, Any],
    ) -> list[str]:
        """Reject stronger ops via envelope difference, not global hierarchy slicing."""
        rejected: list[str] = []
        if requested_env is not None and requested_env.family == approved_env.family:
            diff = envelope_difference(requested_env, approved_env)
            for tool in diff.get("tools_only_in_left") or []:
                rejected.append(f"tool:{tool}")
            if diff.get("operation_left") != diff.get("operation_right"):
                rejected.append(f"{requested_env.family}:{requested_env.operation}")
        blocked_tools = packet.get("akta_constraints", {}).get("blocked_tools", [])
        for tool in blocked_tools:
            label = f"tool:{tool}"
            if label not in rejected:
                rejected.append(label)
        return rejected

    def validate(self, decision: dict[str, Any]) -> None:
        if self.schema:
            jsonschema.validate(instance=decision, schema=self.schema)
