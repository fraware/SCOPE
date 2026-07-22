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
        reviewer_id = decision["reviewer"]["reviewer_id"]
        for index, existing in enumerate(self.votes):
            if existing["reviewer_id"] == reviewer_id:
                if not replace:
                    raise DecisionValidationError(
                        f"Duplicate vote from reviewer {reviewer_id}; "
                        "each reviewer may vote once per session (use --replace-vote to supersede)"
                    )
                vote = self._build_vote(decision)
                self.votes[index] = vote
                return vote
        vote = self._build_vote(decision)
        self.votes.append(vote)
        return vote

    def _build_vote(self, decision: dict[str, Any]) -> dict[str, Any]:
        """Build a vote retaining per-reviewer credential isolation metadata."""
        reviewer = decision.get("reviewer") or {}
        provenance = decision.get("provenance") or {}
        return {
            "vote_id": _new_vote_id(),
            "session_id": self.session_id,
            "decision_id": decision["decision_id"],
            "reviewer_id": reviewer["reviewer_id"],
            "reviewer_role": reviewer["role"],
            "decision_type": decision["decision"]["type"],
            "approved_scope": decision["decision"].get("approved_scope"),
            "submitted_at": decision["decided_at"],
            "reviewer_public_key_ref": decision.get("reviewer_public_key_ref"),
            "reviewer_public_key_path": decision.get("reviewer_public_key_path"),
            "decision_signature": decision.get("decision_signature"),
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
        validate_artifact(artifact, "scope_review_session.schema.json")
        return artifact

    def status(self) -> str:
        if self._safety_veto():
            return "safety_veto"
        if self._has_conflict():
            return "conflict"
        try:
            self.resolve()
            return "quorum_met"
        except (DecisionValidationError, GrantValidationError):
            if any(v["decision_type"].startswith("reject") for v in self.votes):
                return "rejected"
            return "pending"

    def _has_conflict(self) -> bool:
        approvals = [
            v.get("approved_scope")
            for v in self.votes
            if v["decision_type"] in ("approve", "approve_narrower_scope")
            and v.get("approved_scope")
        ]
        return len(set(approvals)) > 1

    def _safety_veto(self) -> bool:
        if not self.quorum_policy.get("safety_veto_roles"):
            return False
        veto_roles = set(self.quorum_policy["safety_veto_roles"])
        for vote in self.votes:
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
            for v in self.votes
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
        if not scopes:
            raise GrantValidationError("Approving votes missing approved_scope")

        from scope.authorization_envelope import (
            EnvelopeConflictError,
            intersect_approving_envelopes,
        )
        from scope.scopes import envelope_for_scope, legacy_scope_for_envelope

        envelopes = []
        for scope_name in scopes:
            envelopes.append(envelope_for_scope(str(scope_name), self.policy))
        try:
            resolved_env = intersect_approving_envelopes(envelopes)
        except EnvelopeConflictError as exc:
            raise GrantValidationError(
                f"Incompatible approving envelopes: {exc.conflict}"
            ) from exc

        # Prefer an original vote scope label matching the resolved family/operation
        matching = []
        for scope_name in scopes:
            env = envelope_for_scope(str(scope_name), self.policy)
            if env.family == resolved_env.family and env.operation == resolved_env.operation:
                matching.append(str(scope_name))
        if matching:
            narrowest = min(matching, key=lambda s: self.policy.scope_hierarchy.index(s))
        else:
            narrowest = legacy_scope_for_envelope(resolved_env) or scopes[0]
        decision_ids = [v["decision_id"] for v in approval_votes]

        return {
            "approved_scope": narrowest,
            "authorization_envelope": resolved_env.to_dict(),
            "contributing_decisions": decision_ids,
            "contributing_roles": sorted({v["reviewer_role"] for v in approval_votes}),
            "quorum_mode": mode,
            "resolution_hash": None,  # filled by caller after hashing
        }
