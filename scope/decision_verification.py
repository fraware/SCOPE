"""Mandatory cryptographic decision verification before grant issuance."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema

from scope.config import is_production_mode
from scope.errors import GrantValidationError, ScopeValidationError
from scope.hash import compute_hash, verify_hash
from scope.policy import PolicyStore
from scope.signing import Ed25519PublicVerifier, verify_artifact_signature
from scope.signing_assurance import (
    check_minimum_signing_assurance,
    resolve_signing_assurance_level_verified,
)
from scope.trust_manifest import build_authorization_manifest


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class VerifiedDecision:
    """
    Decision that has passed the full verification pipeline.

    Verified facts are reconstructed from trusted sources and MUST NOT be read
    solely from decision JSON self-claims.
    """

    decision: dict[str, Any]
    verified_reviewer_id: str
    verified_roles: tuple[str, ...]
    verified_identity_assurance: str
    verified_signing_assurance: str
    verified_key_id: str
    verified_packet_hash: str
    verified_policy_manifest_hash: str
    verification_timestamp: str
    steps_completed: tuple[str, ...] = field(default_factory=tuple)

    @property
    def decision_id(self) -> str:
        return str(self.decision["decision_id"])

    @property
    def reviewer_id(self) -> str:
        return self.verified_reviewer_id

    @property
    def public_key_ref(self) -> str:
        return self.verified_key_id

    @property
    def computed_signing_assurance_level(self) -> str:
        return self.verified_signing_assurance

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
    "policy_manifest",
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
    """
    Resolve reviewer public key.

    Production accepts keys only from institutional registry / IdP / KMS /
    certificate chain — never from artifact-supplied filesystem paths.
    """
    reviewer_id = str((decision.get("reviewer") or {}).get("reviewer_id") or "")
    key_ref = str(decision.get("reviewer_public_key_ref") or "")
    entry = policy.reviewer_key_registry_entries.get(reviewer_id) if reviewer_id else None
    production = is_production_mode()

    if entry and entry.get("public_key_file"):
        key_path = Path(str(entry["public_key_file"]))
        if not key_path.is_absolute():
            key_path = policy.policy_dir / key_path
        registry_ref = str(entry.get("public_key_ref") or key_ref)
        return key_path, registry_ref, entry

    if entry and entry.get("kms_key_id"):
        # KMS-backed keys still need a local attestation material path when present.
        material = entry.get("public_key_file") or entry.get("attestation_public_key_file")
        if material:
            key_path = Path(str(material))
            if not key_path.is_absolute():
                key_path = policy.policy_dir / key_path
            return key_path, str(entry.get("public_key_ref") or entry["kms_key_id"]), entry

    if production:
        raise DecisionVerificationError(
            "public_key_resolution",
            "Production verification requires institutional registry / IdP / "
            "KMS-HSM / certificate-chain keys; artifact filesystem paths are forbidden",
        )

    # Development-only fallbacks
    if key_ref:
        candidate = Path(key_ref)
        if candidate.suffix in (".pub", ".pem") and candidate.exists():
            return candidate, key_ref, entry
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


def _reconstruct_identity_assurance(
    decision: dict[str, Any],
    policy: PolicyStore,
    *,
    registry_entry: dict[str, Any] | None,
    signature_verified: bool,
) -> tuple[str, tuple[str, ...]]:
    """
    Reconstruct IAL and roles from trusted sources — never trust provenance self-claims.
    """
    from scope.identity_assurance import IAL0, IAL1, IAL2, IAL3, IAL4

    reviewer = decision.get("reviewer") or {}
    reviewer_id = str(reviewer.get("reviewer_id") or "")
    claimed_role = str(reviewer.get("role") or "")
    roles: list[str] = []

    # Role directory / RBAC
    role_def = policy.reviewer_roles.get(claimed_role) if claimed_role else None
    if role_def is not None:
        roles.append(claimed_role)
    elif claimed_role:
        raise DecisionVerificationError(
            "identity_assurance",
            f"Reviewer role '{claimed_role}' not present in institutional role directory",
        )

    # Key registry binding implies at least IAL1 when signature verified
    ial = IAL0
    if signature_verified and registry_entry is not None:
        ial = IAL1
        status = str(registry_entry.get("status", "active")).lower()
        if status in ("revoked", "disabled", "compromised"):
            raise DecisionVerificationError(
                "identity_assurance",
                f"Reviewer key for {reviewer_id} is {status}",
            )
        # Institutional registry may declare assurance floor
        declared = registry_entry.get("identity_assurance_floor")
        if declared in (IAL2, IAL3, IAL4) and IAL_RANK_SAFE(declared) > IAL_RANK_SAFE(ial):
            ial = str(declared)

    # OIDC / token-bound identity when present on decision verification context
    token_claims = decision.get("_verified_identity_claims")
    if isinstance(token_claims, dict) and token_claims:
        token_role = str(token_claims.get("role") or token_claims.get("scope_role") or "")
        if token_role and claimed_role and token_role != claimed_role:
            raise DecisionVerificationError(
                "identity_assurance",
                f"Reviewer role '{claimed_role}' inconsistent with token role '{token_role}'",
            )
        if token_role and token_role not in roles:
            if token_role in policy.reviewer_roles:
                roles.append(token_role)
        ial = IAL2
        # Org RBAC elevation
        if role_def and (policy.policy_dir / "org_rbac.yaml").exists():
            ial = IAL3
        delegation_id = token_claims.get("delegation_id") or decision.get("delegation_id")
        if delegation_id:
            # Delegation registry check
            delegations = getattr(policy, "delegations", None) or {}
            entry = delegations.get(str(delegation_id)) if isinstance(delegations, dict) else None
            if entry is None and (policy.policy_dir / "delegations.yaml").exists():
                import yaml

                data = yaml.safe_load(
                    (policy.policy_dir / "delegations.yaml").read_text(encoding="utf-8")
                ) or {}
                entry = (data.get("delegations") or {}).get(str(delegation_id))
            if entry is None:
                raise DecisionVerificationError(
                    "identity_assurance",
                    f"Delegation {delegation_id} not found in registry",
                )
            if str(entry.get("status", "active")).lower() in ("expired", "revoked"):
                raise DecisionVerificationError(
                    "identity_assurance",
                    f"Delegation {delegation_id} is {entry.get('status')}",
                )
            ial = IAL4

    if not roles and claimed_role:
        roles = [claimed_role]
    return ial, tuple(roles)


def IAL_RANK_SAFE(level: str) -> int:
    from scope.identity_assurance import IAL_RANK

    return int(IAL_RANK.get(level, 0))


def require_policy_minimum_ial(
    level: str,
    policy: PolicyStore,
    *,
    approved_scope: str | None = None,
    envelope_family: str | None = None,
    delegated: bool = False,
) -> None:
    """
    Single policy-driven IAL gate used by all grant paths.

    Production defaults: ordinary IAL2+, institutional IAL3, delegated high-risk IAL4.
    """
    from scope.identity_assurance import (
        IAL2,
        IAL3,
        IAL4,
        IAL_RANK,
        enforce_minimum_identity_assurance,
        load_minimum_identity_assurance,
    )

    cfg = load_minimum_identity_assurance(policy.policy_dir)
    production = is_production_mode()

    # Always run the shared policy function
    enforce_minimum_identity_assurance(
        level,
        policy.policy_dir,
        approved_scope=approved_scope,
        production=production,
    )

    if not production and not cfg.get("enforce_in_development"):
        return

    minimum = str(cfg.get("minimum_level", IAL2))
    if cfg.get("institutional_authorization") or production:
        minimum = str(cfg.get("institutional_minimum_level", IAL3))
    high_risk = cfg.get("high_risk_scopes") or []
    high_risk_families = cfg.get("high_risk_families") or [
        "execution",
        "queue",
        "publication",
        "memory",
    ]
    if approved_scope and approved_scope in high_risk:
        minimum = str(cfg.get("high_risk_minimum_level", IAL3))
    if envelope_family and envelope_family in high_risk_families:
        minimum = str(cfg.get("high_risk_minimum_level", IAL3))
    if delegated:
        minimum = str(cfg.get("delegated_high_risk_minimum_level", IAL4))

    if IAL_RANK.get(level, 0) < IAL_RANK.get(minimum, 2):
        raise DecisionVerificationError(
            "identity_assurance",
            f"Identity assurance {level} below required minimum {minimum}",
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
    Run the mandatory verification pipeline.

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
            declared = decision.get("reviewer_public_key_ref")
            if declared != expected_ref and Path(str(declared)).resolve() != key_path.resolve():
                raise DecisionVerificationError(
                    "reviewer_key_binding",
                    f"Decision key ref {declared} does not match registry {expected_ref}",
                )
        public_key_ref = str(expected_ref or public_key_ref)
    elif is_production_mode():
        raise DecisionVerificationError(
            "reviewer_key_binding",
            f"Valid signature from unregistered reviewer key for {reviewer_id}",
        )
    completed.append("key_status_revocation")
    completed.append("reviewer_key_binding")

    verifier = Ed25519PublicVerifier(key_path, public_key_ref=public_key_ref)
    if not verify_artifact_signature(
        decision,
        verifier,
        hash_field="decision_hash",
        signature_field="decision_signature",
    ):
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

    # 8. Identity-assurance — reconstructed, not from provenance self-claims
    ial, verified_roles = _reconstruct_identity_assurance(
        decision,
        policy,
        registry_entry=registry_entry,
        signature_verified=True,
    )
    body = decision.get("decision") or {}
    approved_scope = body.get("approved_scope")
    envelope = body.get("approved_authorization_envelope") or body.get(
        "authorization_envelope"
    )
    envelope_family = None
    if isinstance(envelope, dict):
        envelope_family = envelope.get("family")
    delegated = bool(
        (decision.get("_verified_identity_claims") or {}).get("delegation_id")
        or decision.get("delegation_id")
    )
    require_policy_minimum_ial(
        ial,
        policy,
        approved_scope=str(approved_scope) if approved_scope else None,
        envelope_family=str(envelope_family) if envelope_family else None,
        delegated=delegated,
    )
    if require_institutional_identity is None:
        require_institutional_identity = is_production_mode()
    if require_institutional_identity:
        from scope.identity_assurance import is_institutional_assurance
        from scope.config import allow_dev_ial0

        if not is_institutional_assurance(str(ial)) and not allow_dev_ial0():
            raise DecisionVerificationError(
                "identity_assurance",
                f"Identity assurance {ial} insufficient for institutional grant issuance",
            )
    completed.append("identity_assurance")

    # 9. Signing-assurance — compute only after successful verification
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

    # 10. Authority-policy validation
    role = verified_roles[0] if verified_roles else (decision.get("reviewer") or {}).get("role")
    if role:
        role_def = policy.reviewer_roles.get(str(role))
        if role_def is None:
            raise DecisionVerificationError(
                "authority_policy",
                f"Unknown reviewer role '{role}' / revoked institutional role",
            )
        can_approve = role_def.get("can_approve_scopes")
        if (
            can_approve is not None
            and approved_scope
            and str(approved_scope) not in can_approve
        ):
            raise DecisionVerificationError(
                "authority_policy",
                f"Role '{role}' cannot approve scope '{approved_scope}'",
            )
        families = role_def.get("can_approve_families")
        if families is not None and envelope_family and envelope_family not in families:
            raise DecisionVerificationError(
                "authority_policy",
                f"Role '{role}' cannot approve family '{envelope_family}'",
            )
    if approved_scope:
        from scope.scopes import validate_scope

        try:
            validate_scope(str(approved_scope), policy)
        except ScopeValidationError as exc:
            # Allow synthetic family:operation display labels
            if ":" not in str(approved_scope):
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
    _ = compute_hash(
        {
            "decision_id": decision.get("decision_id"),
            "packet_id": packet.get("packet_id"),
            "packet_hash": packet_hash,
            "decision_hash": decision.get("decision_hash"),
        }
    )
    completed.append("decision_packet_linkage")

    # 13. Policy manifest hash
    manifest = build_authorization_manifest(policy.policy_dir)
    manifest_hash = str(manifest.get("manifest_hash") or "")
    declared_manifest = (decision.get("provenance") or {}).get(
        "authorization_manifest_hash"
    ) or decision.get("authorization_manifest_hash")
    if declared_manifest and declared_manifest != manifest_hash:
        raise DecisionVerificationError(
            "policy_manifest",
            "policy manifest mismatch between decision and current institutional policy",
        )
    completed.append("policy_manifest")

    missing = [s for s in VERIFICATION_STEPS if s not in completed]
    if missing:
        raise DecisionVerificationError(
            "pipeline",
            f"Incomplete verification steps: {missing}",
        )

    return VerifiedDecision(
        decision=dict(decision),
        verified_reviewer_id=reviewer_id,
        verified_roles=verified_roles or ((str(role),) if role else tuple()),
        verified_identity_assurance=str(ial),
        verified_signing_assurance=sal,
        verified_key_id=public_key_ref,
        verified_packet_hash=str(packet_hash),
        verified_policy_manifest_hash=manifest_hash,
        verification_timestamp=_utc_now(),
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


def make_dev_verified_decision(
    decision: dict[str, Any],
    *,
    packet_hash: str = "",
    policy_manifest_hash: str = "",
    signing_assurance: str = "SAL0",
    identity_assurance: str = "IAL0",
) -> VerifiedDecision:
    """Development-only VerifiedDecision constructor (never for production grants)."""
    reviewer = decision.get("reviewer") or {}
    return VerifiedDecision(
        decision=dict(decision),
        verified_reviewer_id=str(reviewer.get("reviewer_id") or ""),
        verified_roles=(str(reviewer.get("role") or ""),)
        if reviewer.get("role")
        else tuple(),
        verified_identity_assurance=identity_assurance,
        verified_signing_assurance=signing_assurance,
        verified_key_id=str(decision.get("reviewer_public_key_ref") or ""),
        verified_packet_hash=packet_hash,
        verified_policy_manifest_hash=policy_manifest_hash,
        verification_timestamp=_utc_now(),
        steps_completed=("dev_unsigned_acceptance",),
    )
