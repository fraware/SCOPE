"""Multi-reviewer session and quorum resolution."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from scope.errors import DecisionValidationError, GrantValidationError
from scope.ids import new_session_id as _new_session_id
from scope.ids import new_vote_id as _new_vote_id
from scope.policy import PolicyStore
from scope.schema_util import validate_artifact


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class ReviewSession:
    """Collect reviewer votes and resolve quorum for multi-review actions."""

    def __init__(
        self,
        packet: dict[str, Any],
        policy: PolicyStore,
        *,
        quorum_policy: dict[str, Any] | None = None,
    ) -> None:
        self.packet = packet
        self.policy = policy
        self.action_type = packet["review_request"]["scientific_action_type"]
        domain_overlay = packet.get("scientific_context", {}).get("domain_overlay")
        self.required_roles = policy.get_required_roles(
            self.action_type, domain_overlay=domain_overlay
        )
        self.quorum_policy = quorum_policy or self._default_quorum()
        self.session_id = _new_session_id()
        self.votes: list[dict[str, Any]] = []
        self.created_at = _utc_now()
        self.packet_snapshot = dict(packet)

    def _default_quorum(self) -> dict[str, Any]:
        domain_overlay = self.packet.get("scientific_context", {}).get("domain_overlay")
        entry = self.policy.get_matrix_entry(self.action_type, domain_overlay=domain_overlay)
        if entry.get("require_all"):
            return {"mode": "require_all", "required_roles": self.required_roles}
        if entry.get("require_any"):
            return {"mode": "require_any", "required_roles": self.required_roles}
        roles = self.required_roles[:1] or self.required_roles
        return {"mode": "require_all", "required_roles": roles}

    def add_vote(
        self,
        decision: dict[str, Any],
        *,
        replace: bool = False,
    ) -> dict[str, Any]:
        """
        Record a vote. Each reviewer may cast one active vote.

        When ``replace=True``, the prior active vote is marked ``superseded`` and
        retained for audit; only the latest non-superseded vote counts for quorum.
        """
        reviewer_id = decision["reviewer"]["reviewer_id"]
        # Packet binding: vote must target this session's packet.
        decision_packet = decision.get("packet_id") or (decision.get("source") or {}).get(
            "packet_id"
        )
        if decision_packet and decision_packet != self.packet.get("packet_id"):
            raise DecisionValidationError(
                f"Vote packet_id {decision_packet} does not match session packet "
                f"{self.packet.get('packet_id')}"
            )
        linked_hash = (decision.get("source") or {}).get("packet_hash")
        session_hash = self.packet.get("packet_hash")
        if linked_hash and session_hash and linked_hash != session_hash:
            raise DecisionValidationError(
                "Vote source.packet_hash does not match session packet_hash"
            )

        vote = self._build_vote(decision)
        allow_multi = bool(self.quorum_policy.get("allow_same_reviewer_multiple_roles"))
        vote_role = str(vote.get("reviewer_role") or "")
        for index, existing in enumerate(self.votes):
            if existing.get("superseded"):
                continue
            same_reviewer = existing["reviewer_id"] == reviewer_id
            if not same_reviewer:
                continue
            same_role = str(existing.get("reviewer_role") or "") == vote_role
            # Default: one active vote per reviewer. With explicit policy, one
            # active vote per (reviewer, role) so a reviewer may fill multiple
            # required roles only when allow_same_reviewer_multiple_roles is set.
            if allow_multi and not same_role:
                continue
            if not replace:
                existing_role = str(existing.get("reviewer_role") or "")
                if vote_role and existing_role and vote_role != existing_role:
                    raise DecisionValidationError(
                        f"Same reviewer {reviewer_id} cannot fill two required roles "
                        "without explicit quorum_policy.allow_same_reviewer_multiple_roles"
                    )
                raise DecisionValidationError(
                    f"Duplicate vote from reviewer {reviewer_id}; "
                    "each reviewer may vote once per session "
                    "(use --replace-vote to supersede)"
                    + (f" for role {vote_role}" if allow_multi else "")
                )
            # Keep superseded vote for audit; mark and append replacement.
            existing["superseded"] = True
            existing["superseded_at"] = _utc_now()
            existing["superseded_by_vote_id"] = vote["vote_id"]
            vote["supersedes_vote_id"] = existing["vote_id"]
            self.votes.append(vote)
            return vote
        if not allow_multi:
            # Guard: without explicit policy, reject a second active role from
            # the same reviewer even if uniqueness somehow diverged.
            active_roles = {
                str(v.get("reviewer_role") or "")
                for v in self.votes
                if v.get("reviewer_id") == reviewer_id and not v.get("superseded")
            }
            if active_roles and vote_role not in active_roles:
                raise DecisionValidationError(
                    f"Same reviewer {reviewer_id} cannot fill two required roles "
                    "without explicit quorum_policy.allow_same_reviewer_multiple_roles"
                )
        self.votes.append(vote)
        return vote

    def active_votes(self) -> list[dict[str, Any]]:
        """Latest non-superseded vote(s) per reviewer (deterministic order)."""
        allow_multi = bool(self.quorum_policy.get("allow_same_reviewer_multiple_roles"))
        if allow_multi:
            latest: dict[tuple[str, str], dict[str, Any]] = {}
            for vote in self.votes:
                if vote.get("superseded"):
                    continue
                key = (str(vote["reviewer_id"]), str(vote.get("reviewer_role") or ""))
                latest[key] = vote
            return list(latest.values())
        latest_by_reviewer: dict[str, dict[str, Any]] = {}
        for vote in self.votes:
            if vote.get("superseded"):
                continue
            latest_by_reviewer[str(vote["reviewer_id"])] = vote
        return list(latest_by_reviewer.values())

    def provisional_status(self) -> str:
        """Raw-vote status (unverified). Not final institutional quorum."""
        return self.status()

    def superseded_vote_ids(self) -> list[str]:
        return [str(v["vote_id"]) for v in self.votes if v.get("superseded")]

    def _build_vote(self, decision: dict[str, Any]) -> dict[str, Any]:
        """Build a vote retaining per-reviewer credential isolation metadata."""
        reviewer = decision.get("reviewer") or {}
        provenance = decision.get("provenance") or {}
        body = decision.get("decision") or {}
        return {
            "vote_id": _new_vote_id(),
            "session_id": self.session_id,
            "decision_id": decision["decision_id"],
            "reviewer_id": reviewer["reviewer_id"],
            "reviewer_role": reviewer["role"],
            "decision_type": body["type"],
            "approved_scope": body.get("approved_scope"),
            "approved_authorization_envelope": body.get(
                "approved_authorization_envelope"
            )
            or body.get("authorization_envelope"),
            "submitted_at": decision["decided_at"],
            "superseded": False,
            "reviewer_public_key_ref": decision.get("reviewer_public_key_ref"),
            "reviewer_public_key_path": decision.get("reviewer_public_key_path"),
            "decision_signature": decision.get("decision_signature"),
            "decision_hash": decision.get("decision_hash"),
            "signed_payload_hash": decision.get("signed_payload_hash"),
            "identity_credential_ref": (
                decision.get("identity_credential_ref")
                or provenance.get("identity_credential_ref")
                or reviewer.get("identity_credential_ref")
            ),
            "signing_provider": (
                decision.get("signing_provider")
                or provenance.get("signing_provider")
                or reviewer.get("signing_provider")
            ),
            "signing_key_id": (
                decision.get("signing_key_id")
                or provenance.get("signing_key_id")
                or decision.get("reviewer_public_key_ref")
            ),
            "identity_assurance_level": decision.get("identity_assurance_level")
            or provenance.get("identity_assurance_level"),
            "signing_assurance_level": decision.get("signing_assurance_level")
            or provenance.get("signing_assurance_level"),
            "authority_checks": decision.get("authority_checks")
            or provenance.get("authority_checks"),
            "canonical_decision": dict(decision),
        }

    @classmethod
    def from_artifact(
        cls,
        artifact: dict[str, Any],
        packet: dict[str, Any],
        policy: PolicyStore,
    ) -> ReviewSession:
        """Restore a session from a persisted artifact."""
        session = cls.__new__(cls)
        session.packet = packet
        session.policy = policy
        session.action_type = artifact["scientific_action_type"]
        session.required_roles = artifact["required_roles"]
        session.quorum_policy = artifact["quorum_policy"]
        session.session_id = artifact["session_id"]
        session.votes = list(artifact.get("votes", []))
        session.created_at = artifact["created_at"]
        session.packet_snapshot = artifact.get("packet_snapshot") or dict(packet)
        return session

    def to_artifact(self) -> dict[str, Any]:
        from scope._version import __version__

        artifact = {
            "session_id": self.session_id,
            "session_version": __version__,
            "packet_id": self.packet["packet_id"],
            "scientific_action_type": self.action_type,
            "quorum_policy": self.quorum_policy,
            "required_roles": self.required_roles,
            "votes": self.votes,
            "created_at": self.created_at,
            "status": self.status(),
            "packet_snapshot": self.packet_snapshot,
        }
        chain_id = self.packet.get("action_chain_id")
        if chain_id:
            artifact["action_chain_id"] = chain_id
        review_mode = self.packet.get("review_mode")
        if review_mode:
            artifact["review_mode"] = review_mode
        validate_artifact(artifact, "scope_review_session.schema.json")
        return artifact

    def status(self) -> str:
        if self._safety_veto():
            return "safety_veto"
        conflict = self._envelope_conflict_status()
        if conflict:
            return conflict
        try:
            self.resolve()
            return "quorum_met"
        except (DecisionValidationError, GrantValidationError) as exc:
            message = str(exc).lower()
            if "no_effective_authorization" in message or "empty allowed" in message:
                return "no_effective_authorization"
            if any(
                v["decision_type"].startswith("reject") for v in self.active_votes()
            ):
                return "rejected"
            return "pending"

    def _envelope_conflict_status(self) -> str | None:
        """Derive conflict status from envelope intersection, not legacy scope strings."""
        from scope.authorization_envelope import (
            AuthorizationEnvelope,
            EnvelopeConflictError,
            envelope_intersection,
        )
        from scope.scopes import envelope_for_scope

        approvals = [
            v
            for v in self.active_votes()
            if v["decision_type"] in ("approve", "approve_narrower_scope")
        ]
        if len(approvals) < 2:
            return None
        envelopes: list[AuthorizationEnvelope] = []
        for vote in approvals:
            raw = vote.get("approved_authorization_envelope")
            if raw:
                envelopes.append(AuthorizationEnvelope.from_dict(dict(raw)))
            elif vote.get("approved_scope"):
                envelopes.append(envelope_for_scope(str(vote["approved_scope"]), self.policy))
        if len(envelopes) < 2:
            return None
        try:
            result = envelopes[0]
            for env in envelopes[1:]:
                result = envelope_intersection(result, env)
            if not result.allowed_tools:
                return "no_effective_authorization"
        except EnvelopeConflictError as exc:
            ctype = (exc.conflict or {}).get("type")
            if ctype == "family_mismatch":
                return "capability_conflict"
            if ctype == "target_conflict":
                return "target_conflict"
            return "capability_conflict"
        return None

    def _has_conflict(self) -> bool:
        """Deprecated: use _envelope_conflict_status."""
        return self._envelope_conflict_status() is not None

    def _safety_veto(self) -> bool:
        if not self.quorum_policy.get("safety_veto_roles"):
            return False
        veto_roles = set(self.quorum_policy["safety_veto_roles"])
        for vote in self.active_votes():
            if vote["reviewer_role"] in veto_roles and vote["decision_type"] == "reject":
                return True
        return False

    def resolve(self) -> dict[str, Any]:
        """Resolve quorum and return grant-eligible decision summary."""
        if self._safety_veto():
            raise GrantValidationError("Safety veto blocked grant issuance")

        mode = self.quorum_policy.get("mode", "require_all")
        approval_votes = [
            v
            for v in self.active_votes()
            if v["decision_type"] in ("approve", "approve_narrower_scope")
        ]

        if mode == "require_all":
            voted_roles = {v["reviewer_role"] for v in approval_votes}
            missing = [r for r in self.required_roles if r not in voted_roles]
            if missing:
                raise GrantValidationError(f"Quorum not met: missing roles {missing}")
        elif mode == "require_any":
            if not approval_votes:
                raise GrantValidationError("Quorum not met: no approving vote")
        elif mode == "n_of_m":
            n = int(self.quorum_policy.get("n", 1))
            if len(approval_votes) < n:
                raise GrantValidationError(
                    f"Quorum not met: need {n} approvals, got {len(approval_votes)}"
                )
        elif mode == "statistical_co_review":
            ds_votes = [v for v in approval_votes if v["reviewer_role"] == "statistical_reviewer"]
            if not ds_votes:
                raise GrantValidationError("Statistical co-review required but missing")
            if not approval_votes:
                raise GrantValidationError("Quorum not met: no approving vote")
        else:
            raise DecisionValidationError(f"Unknown quorum mode: {mode}")

        if not approval_votes:
            raise GrantValidationError("No approving decisions for grant issuance")

        scopes = [v["approved_scope"] for v in approval_votes if v.get("approved_scope")]
        from scope.authorization_envelope import (
            AuthorizationEnvelope,
            EnvelopeConflictError,
            intersect_approving_envelopes,
        )
        from scope.scopes import envelope_for_scope, legacy_scope_for_envelope

        envelopes = []
        for vote in approval_votes:
            raw = vote.get("approved_authorization_envelope")
            if raw:
                envelopes.append(AuthorizationEnvelope.from_dict(dict(raw)))
            elif vote.get("approved_scope"):
                envelopes.append(
                    envelope_for_scope(str(vote["approved_scope"]), self.policy)
                )
        if not envelopes:
            raise GrantValidationError(
                "Approving votes missing approved_authorization_envelope"
            )
        try:
            resolved_env = intersect_approving_envelopes(envelopes)
        except EnvelopeConflictError as exc:
            raise GrantValidationError(
                f"Incompatible approving envelopes: {exc.conflict}"
            ) from exc
        if not resolved_env.allowed_tools:
            raise GrantValidationError(
                "no_effective_authorization: empty allowed-tool intersection"
            )

        # Prefer an original vote scope label matching the resolved family/operation
        matching = []
        for scope_name in scopes:
            if not scope_name:
                continue
            try:
                env = envelope_for_scope(str(scope_name), self.policy)
            except Exception:
                continue
            if env.family == resolved_env.family and env.operation == resolved_env.operation:
                matching.append(str(scope_name))
        if matching:
            narrowest = min(matching, key=lambda s: self.policy.scope_hierarchy.index(s))
        else:
            narrowest = legacy_scope_for_envelope(resolved_env) or (
                scopes[0] if scopes else f"{resolved_env.family}:{resolved_env.operation}"
            )
        decision_ids = [v["decision_id"] for v in approval_votes]

        return {
            "approved_scope": narrowest,
            "authorization_envelope": resolved_env.to_dict(),
            "resolved_authorization_envelope": resolved_env.to_dict(),
            "contributing_decisions": decision_ids,
            "contributing_roles": sorted({v["reviewer_role"] for v in approval_votes}),
            "quorum_mode": mode,
            "resolution_hash": None,  # filled by caller after hashing
        }
