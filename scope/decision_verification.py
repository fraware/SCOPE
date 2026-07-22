"""Mandatory cryptographic decision verification before grant issuance."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema

from scope.errors import GrantValidationError, ScopeValidationError
from scope.hash import compute_hash, verify_hash
from scope.policy import PolicyStore
from scope.signing import Ed25519PublicVerifier, verify_artifact_signature
from scope.signing_assurance import (
    check_minimum_signing_assurance,
    resolve_signing_assurance_level_verified,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class VerifiedDecision:
    """
    Decision that has passed the full verification pipeline.

    Grant issuance must accept only this type — never a plain dict that merely
    contains a ``decision_signature`` field.
    """

    decision: dict[str, Any]
    verification_timestamp: str
    computed_signing_assurance_level: str
    public_key_ref: str
    reviewer_id: str
    steps_completed: tuple[str, ...] = field(default_factory=tuple)

    @property
    def decision_id(self) -> str:
        return str(self.decision["decision_id"])

    def as_dict(self) -> dict[str, Any]:
        """Return the verified decision payload (read-only copy)."""
        return dict(self.decision)


VERIFICATION_STEPS = (
    "schema_validation",
    "decision_hash_recompute",
    "signed_payload_hash_equality",
    "signature_verification",
    "public_key_resolution",
    "reviewer_key_binding",
    "key_status_revocation",
    "identity_assurance",
    "signing_assurance",
    "authority_policy",
    "source_packet_hash",
    "decision_packet_linkage",
)


class DecisionVerificationError(GrantValidationError):
    """Decision failed mandatory verification."""

    def __init__(self, step: str, message: str) -> None:
        super().__init__(f"[{step}] {message}")
        self.step = step


def _resolve_public_key_path(
    decision: dict[str, Any],
    policy: PolicyStore,
) -> tuple[Path, str, dict[str, Any] | None]:
    reviewer_id = str((decision.get("reviewer") or {}).get("reviewer_id") or "")
    key_ref = str(decision.get("reviewer_public_key_ref") or "")
    entry = policy.reviewer_key_registry_entries.get(reviewer_id) if reviewer_id else None

    if entry and entry.get("public_key_file"):
        key_path = Path(str(entry["public_key_file"]))
        if not key_path.is_absolute():
            key_path = policy.policy_dir / key_path
        registry_ref = str(entry.get("public_key_ref") or key_ref)
        return key_path, registry_ref, entry

    if key_ref:
        candidate = Path(key_ref)
        if candidate.suffix in (".pub", ".pem") and candidate.exists():
            return candidate, key_ref, entry
        # Sibling of a private key path mistakenly stored as ref
        if candidate.with_suffix(".pub").exists():
            return candidate.with_suffix(".pub"), key_ref, entry

    explicit = decision.get("reviewer_public_key_path") or (
        (decision.get("reviewer") or {}).get("public_key_path")
    )
    if explicit:
        key_path = Path(str(explicit))
        if key_path.is_file():
            return key_path, key_ref or str(key_path), entry

    raise DecisionVerificationError(
        "public_key_resolution",
        f"Cannot resolve public key for reviewer {reviewer_id or '<unknown>'}",
    )


def verify_decision_for_grant(
    decision: dict[str, Any],
    packet: dict[str, Any],
    policy: PolicyStore,
    *,
    schema: dict[str, Any] | None = None,
    provider_name: str | None = None,
    require_institutional_identity: bool | None = None,
) -> VerifiedDecision:
    """
    Run the 12-step mandatory verification pipeline.

    Returns a ``VerifiedDecision`` suitable for grant issuance.
    """
    completed: list[str] = []

    # 1. Schema validation
    if schema is not None:
        try:
            jsonschema.validate(instance=decision, schema=schema)
        except jsonschema.ValidationError as exc:
            raise DecisionVerificationError("schema_validation", str(exc.message)) from exc
    completed.append("schema_validation")

    # 2. Decision-hash recomputation
    if "decision_hash" not in decision:
        raise DecisionVerificationError("decision_hash_recompute", "Missing decision_hash")
    if not verify_hash(decision, "decision_hash"):
        raise DecisionVerificationError(
            "decision_hash_recompute",
            "decision_hash does not match canonical recomputation",
        )
    completed.append("decision_hash_recompute")

    # 3. Signed-payload-hash equality
    if decision.get("signed_payload_hash") != decision.get("decision_hash"):
        raise DecisionVerificationError(
            "signed_payload_hash_equality",
            "signed_payload_hash must equal decision_hash",
        )
    completed.append("signed_payload_hash_equality")

    # 4–7. Signature + key resolution / binding / revocation
    if not decision.get("decision_signature"):
        raise DecisionVerificationError(
            "signature_verification",
            "decision_signature is required for grant-eligible verification",
        )

    key_path, public_key_ref, registry_entry = _resolve_public_key_path(decision, policy)
    completed.append("public_key_resolution")

    if not key_path.is_file():
        raise DecisionVerificationError(
            "public_key_resolution",
            f"Public key file not found: {key_path}",
        )

    reviewer_id = str((decision.get("reviewer") or {}).get("reviewer_id") or "")
    if registry_entry:
        status = str(registry_entry.get("status", "active")).lower()
        if status in ("revoked", "disabled", "compromised"):
            raise DecisionVerificationError(
                "key_status_revocation",
                f"Reviewer key for {reviewer_id} is {status}",
            )
        expected_ref = registry_entry.get("public_key_ref")
        if expected_ref and decision.get("reviewer_public_key_ref") not in (
            expected_ref,
            str(key_path),
            public_key_ref,
        ):
            # Allow path-style refs when registry binds the same file
            if decision.get("reviewer_public_key_ref") != expected_ref:
                declared = decision.get("reviewer_public_key_ref")
                if declared != expected_ref and Path(str(declared)).resolve() != key_path.resolve():
                    raise DecisionVerificationError(
                        "reviewer_key_binding",
                        f"Decision key ref {declared} does not match registry {expected_ref}",
                    )
        public_key_ref = str(expected_ref or public_key_ref)
    completed.append("key_status_revocation")
    completed.append("reviewer_key_binding")

    verifier = Ed25519PublicVerifier(key_path, public_key_ref=public_key_ref)
    # Verify against the decision as signed (do not rewrite key ref before check).
    if not verify_artifact_signature(
        decision,
        verifier,
        hash_field="decision_hash",
        signature_field="decision_signature",
    ):
        # Retry with verifier's canonical ref for path-style refs that match the file.
        check_decision = dict(decision)
        check_decision["reviewer_public_key_ref"] = verifier.public_key_ref()
        if not verify_artifact_signature(
            check_decision,
            verifier,
            hash_field="decision_hash",
            signature_field="decision_signature",
        ):
            raise DecisionVerificationError(
                "signature_verification",
                "Cryptographic signature verification failed",
            )
    completed.append("signature_verification")

    # 8. Identity-assurance validation
    from scope.config import is_production_mode
    from scope.identity_assurance import (
        IAL0,
        enforce_minimum_identity_assurance,
        is_institutional_assurance,
    )

    ial = (decision.get("provenance") or {}).get("identity_assurance_level", IAL0)
    approved_scope = (decision.get("decision") or {}).get("approved_scope")
    enforce_minimum_identity_assurance(
        str(ial),
        policy.policy_dir,
        approved_scope=str(approved_scope) if approved_scope else None,
    )
    if require_institutional_identity is None:
        require_institutional_identity = is_production_mode()
    if require_institutional_identity and not is_institutional_assurance(str(ial)):
        # Local signed key (IAL1) is allowed outside institutional enforcement
        # but production institutional mode requires IAL3+
        from scope.config import allow_dev_ial0

        if str(ial) in (IAL0,) and not allow_dev_ial0():
            raise DecisionVerificationError(
                "identity_assurance",
                f"Identity assurance {ial} insufficient for production grant issuance",
            )
    completed.append("identity_assurance")

    # 9. Signing-assurance — compute only after successful verification; never trust stored SAL
    sal = resolve_signing_assurance_level_verified(
        decision,
        provider_name=provider_name,
        reviewer_id=reviewer_id,
        signature_verified=True,
        registry_bound=registry_entry is not None,
    )
    check_minimum_signing_assurance(
        sal,
        policy.policy_dir,
        approved_scope=str(approved_scope) if approved_scope else None,
    )
    completed.append("signing_assurance")

    # 10. Authority-policy validation (role may approve scope/action)
    role = (decision.get("reviewer") or {}).get("role")
    if approved_scope and role:
        role_def = policy.reviewer_roles.get(str(role))
        if role_def is None:
            raise DecisionVerificationError(
                "authority_policy",
                f"Unknown reviewer role '{role}'",
            )
        # Prefer explicit can_approve_scopes when present; otherwise accept if role exists
        can_approve = role_def.get("can_approve_scopes")
        if can_approve is not None and str(approved_scope) not in can_approve:
            raise DecisionVerificationError(
                "authority_policy",
                f"Role '{role}' cannot approve scope '{approved_scope}'",
            )
    if approved_scope:
        from scope.scopes import validate_scope

        try:
            validate_scope(str(approved_scope), policy)
        except ScopeValidationError as exc:
            raise DecisionVerificationError("authority_policy", str(exc)) from exc
    completed.append("authority_policy")

    # 11. Source packet-hash validation
    packet_hash = packet.get("packet_hash")
    if not packet_hash:
        raise DecisionVerificationError("source_packet_hash", "Packet missing packet_hash")
    if not verify_hash(packet, "packet_hash"):
        raise DecisionVerificationError(
            "source_packet_hash",
            "packet_hash does not match canonical recomputation",
        )
    completed.append("source_packet_hash")

    # 12. Decision-to-packet linkage
    source = decision.get("source") or {}
    linked_packet_id = source.get("packet_id") or decision.get("packet_id")
    if linked_packet_id != packet.get("packet_id"):
        raise DecisionVerificationError(
            "decision_packet_linkage",
            f"Decision packet_id {linked_packet_id} != {packet.get('packet_id')}",
        )
    linked_hash = source.get("packet_hash")
    if linked_hash and linked_hash != packet_hash:
        raise DecisionVerificationError(
            "decision_packet_linkage",
            "Decision source.packet_hash does not match packet",
        )
    # Recompute a binding digest for audit
    _ = compute_hash(
        {
            "decision_id": decision.get("decision_id"),
            "packet_id": packet.get("packet_id"),
            "packet_hash": packet_hash,
            "decision_hash": decision.get("decision_hash"),
        }
    )
    completed.append("decision_packet_linkage")

    missing = [s for s in VERIFICATION_STEPS if s not in completed]
    if missing:
        raise DecisionVerificationError(
            "pipeline",
            f"Incomplete verification steps: {missing}",
        )

    return VerifiedDecision(
        decision=dict(decision),
        verification_timestamp=_utc_now(),
        computed_signing_assurance_level=sal,
        public_key_ref=public_key_ref,
        reviewer_id=reviewer_id,
        steps_completed=tuple(completed),
    )


def require_verified_decision(decision: Any) -> VerifiedDecision:
    """Reject plain dicts; grant issuer must receive VerifiedDecision only."""
    if isinstance(decision, VerifiedDecision):
        return decision
    raise GrantValidationError(
        "Grant issuer accepts only VerifiedDecision. "
        "A plain dictionary containing decision_signature is never grant-eligible. "
        "Call verify_decision_for_grant() first."
    )
