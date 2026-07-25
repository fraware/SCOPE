"""Reviewer independence evidence (SCOPE-AS-02).

Independence blocks record declared relationships, conflict statements, and
blinding conditions. They do not prove honesty or competence (ADR-0004).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from scope.config import is_production_mode
from scope.errors import DecisionValidationError, RoleValidationError

INDEPENDENCE_SCHEMA_VERSION = "scope-reviewer-independence-v1"

RELATIONSHIP_VALUES = frozenset(
    {"none", "same_team", "same_org", "direct_collaborator", "unknown"}
)
BLINDING_VALUES = frozenset({"blinded", "unblinded", "not_applicable"})

# Modes that authorize or sit adjacent to execution (AS-03 vocabulary; fail-closed here).
from scope.review_mode import (
    EXECUTION_ADJACENT_REVIEW_MODES,
    resolve_review_mode as _resolve_review_mode_impl,
)

IAL_VALUES = frozenset({"IAL0", "IAL1", "IAL2", "IAL3", "IAL4"})


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def resolve_review_mode(
    *,
    packet: dict[str, Any] | None = None,
    decision: dict[str, Any] | None = None,
    review_mode: str | None = None,
) -> str | None:
    """Resolve review_mode from explicit arg, decision, or packet (ADR-0005)."""
    return _resolve_review_mode_impl(
        packet=packet, decision=decision, review_mode=review_mode
    )


def requires_independence_enforcement(
    *,
    packet: dict[str, Any] | None = None,
    decision: dict[str, Any] | None = None,
    review_mode: str | None = None,
) -> bool:
    """
    Production and execution-adjacent paths require a complete independence block.

    Unknown / unset modes outside production do not force independence.
    Fail closed when production or execution-adjacent.
    """
    if is_production_mode():
        return True
    mode = resolve_review_mode(
        packet=packet, decision=decision, review_mode=review_mode
    )
    return mode in EXECUTION_ADJACENT_REVIEW_MODES if mode else False


def conflict_declaration_present(reviewer: dict[str, Any]) -> bool:
    """True when structured conflict_declaration exists (or complete independence)."""
    independence = reviewer.get("independence")
    if isinstance(independence, dict):
        decl = independence.get("conflict_declaration")
        if isinstance(decl, dict) and isinstance(decl.get("declared"), bool):
            return True
        return False
    # Legacy-only path never counts as a structured declaration for enforcement.
    return False


def legacy_conflict_declared(reviewer: dict[str, Any]) -> bool:
    """Readable legacy bool: prefer structured declaration when present."""
    independence = reviewer.get("independence")
    if isinstance(independence, dict):
        decl = independence.get("conflict_declaration")
        if isinstance(decl, dict) and isinstance(decl.get("declared"), bool):
            return bool(decl["declared"])
    if "conflict_declared" in reviewer:
        return bool(reviewer["conflict_declared"])
    return False


def sync_legacy_conflict_flag(reviewer: dict[str, Any]) -> None:
    """Keep top-level conflict_declared aligned with independence when present."""
    independence = reviewer.get("independence")
    if not isinstance(independence, dict):
        return
    decl = independence.get("conflict_declaration")
    if isinstance(decl, dict) and isinstance(decl.get("declared"), bool):
        reviewer["conflict_declared"] = bool(decl["declared"])


def _required_expertise_from_packet(packet: dict[str, Any] | None) -> list[str]:
    if not packet:
        return []
    req = packet.get("review_request") or {}
    raw = req.get("required_expertise")
    if isinstance(raw, list):
        return [str(x) for x in raw]
    ctx = packet.get("scientific_context") or {}
    raw_ctx = ctx.get("required_expertise")
    if isinstance(raw_ctx, list):
        return [str(x) for x in raw_ctx]
    return []


def build_independence_block(
    reviewer: dict[str, Any],
    *,
    packet: dict[str, Any] | None = None,
    identity_assurance_level: str | None = None,
    decided_at: str | None = None,
) -> dict[str, Any]:
    """
    Build a versioned independence object from reviewer input.

    Fail closed: required fields must be supplied by the caller (no invented
    relationship or blinding defaults beyond explicit input).
    """
    existing = reviewer.get("independence")
    if isinstance(existing, dict) and existing:
        block = dict(existing)
    else:
        block = {}

    block["independence_schema_version"] = str(
        block.get("independence_schema_version") or INDEPENDENCE_SCHEMA_VERSION
    )
    block["role"] = str(block.get("role") or reviewer.get("role") or "")
    if block.get("domain") is None and reviewer.get("domain") is not None:
        block["domain"] = str(reviewer["domain"])
    elif "domain" in block and block["domain"] is not None:
        block["domain"] = str(block["domain"])

    # Optional IAL: record only when supplied on the independence block / reviewer.
    # Do not invent from ambient provenance during build — signing may upgrade IAL0→IAL1
    # while institutional verification uses registry floor (e.g. IAL3).
    existing_ial = block.get("identity_assurance_level") or reviewer.get(
        "identity_assurance_level"
    )
    if existing_ial is not None:
        block["identity_assurance_level"] = str(existing_ial)
    if identity_assurance_level is not None and block.get("identity_assurance_level"):
        if str(block["identity_assurance_level"]) != str(identity_assurance_level):
            raise DecisionValidationError(
                "independence.identity_assurance_level "
                f"{block['identity_assurance_level']!r} inconsistent with "
                f"provenance {identity_assurance_level!r}"
            )

    decl = block.get("conflict_declaration")
    if not isinstance(decl, dict):
        if "conflict_declared" in reviewer or "conflict_declaration" in reviewer:
            # Structured declaration required for new writers; promote legacy only
            # when caller also supplied statement/declared_at under independence.
            raise DecisionValidationError(
                "independence.conflict_declaration structured object is required "
                f"(schema {INDEPENDENCE_SCHEMA_VERSION}); legacy conflict_declared "
                "alone is not sufficient on independence-enforced paths"
            )
        raise DecisionValidationError(
            "independence.conflict_declaration is required "
            f"(schema {INDEPENDENCE_SCHEMA_VERSION})"
        )
    declared = decl.get("declared")
    if not isinstance(declared, bool):
        raise DecisionValidationError(
            "independence.conflict_declaration.declared must be a boolean"
        )
    statement = decl.get("statement")
    if statement is not None and not isinstance(statement, str):
        raise DecisionValidationError(
            "independence.conflict_declaration.statement must be a string when present"
        )
    declared_at = decl.get("declared_at") or decided_at or _utc_now()
    block["conflict_declaration"] = {
        "declared": declared,
        "declared_at": str(declared_at),
        **({"statement": str(statement)} if statement is not None else {}),
    }

    for rel_field in (
        "relationship_to_evidence_producer",
        "relationship_to_action_owner",
    ):
        if rel_field not in block:
            raise DecisionValidationError(f"independence.{rel_field} is required")
        value = str(block[rel_field])
        if value not in RELATIONSHIP_VALUES:
            raise DecisionValidationError(
                f"independence.{rel_field} must be one of "
                f"{sorted(RELATIONSHIP_VALUES)}; got {value!r}"
            )
        block[rel_field] = value

    if "required_expertise" not in block:
        block["required_expertise"] = _required_expertise_from_packet(packet)
    elif not isinstance(block["required_expertise"], list):
        raise DecisionValidationError("independence.required_expertise must be a list")
    else:
        block["required_expertise"] = [str(x) for x in block["required_expertise"]]

    if "actual_scope_of_review" not in block or block["actual_scope_of_review"] in (
        None,
        "",
    ):
        raise DecisionValidationError(
            "independence.actual_scope_of_review is required and must be non-empty"
        )
    block["actual_scope_of_review"] = str(block["actual_scope_of_review"])

    if "saw_model_recommendations" not in block:
        raise DecisionValidationError(
            "independence.saw_model_recommendations is required"
        )
    if not isinstance(block["saw_model_recommendations"], bool):
        raise DecisionValidationError(
            "independence.saw_model_recommendations must be a boolean"
        )

    if "blinding_condition" not in block:
        raise DecisionValidationError("independence.blinding_condition is required")
    blinding = str(block["blinding_condition"])
    if blinding not in BLINDING_VALUES:
        raise DecisionValidationError(
            f"independence.blinding_condition must be one of "
            f"{sorted(BLINDING_VALUES)}; got {blinding!r}"
        )
    block["blinding_condition"] = blinding

    return block


def validate_independence_block(
    independence: dict[str, Any],
    *,
    reviewer_role: str,
    required_review_roles: list[str] | None = None,
    provenance_ial: str | None = None,
    require_conflict_declaration: bool = True,
    policy_requires_blinded: bool = False,
) -> None:
    """Semantic validation of an independence block. Fail closed on inconsistency."""
    version = independence.get("independence_schema_version")
    if version != INDEPENDENCE_SCHEMA_VERSION:
        raise DecisionValidationError(
            f"Unsupported independence_schema_version {version!r}; "
            f"expected {INDEPENDENCE_SCHEMA_VERSION!r}"
        )

    role = str(independence.get("role") or "")
    if not role:
        raise DecisionValidationError("independence.role is required")
    if role != reviewer_role:
        raise DecisionValidationError(
            f"independence.role {role!r} does not match reviewer.role {reviewer_role!r}"
        )

    if required_review_roles is not None and role not in required_review_roles:
        raise RoleValidationError(
            f"Reviewer role '{role}' is not in required_review_roles "
            f"{list(required_review_roles)}"
        )

    if require_conflict_declaration:
        decl = independence.get("conflict_declaration")
        if not isinstance(decl, dict) or not isinstance(decl.get("declared"), bool):
            raise DecisionValidationError(
                "independence.conflict_declaration with boolean 'declared' is required "
                "on production / execution-adjacent paths"
            )
        if not decl.get("declared_at"):
            raise DecisionValidationError(
                "independence.conflict_declaration.declared_at is required"
            )

    for rel_field in (
        "relationship_to_evidence_producer",
        "relationship_to_action_owner",
    ):
        value = independence.get(rel_field)
        if value not in RELATIONSHIP_VALUES:
            raise DecisionValidationError(
                f"independence.{rel_field} must be one of {sorted(RELATIONSHIP_VALUES)}"
            )
        # unknown is allowed and recorded; no further gate.

    ial = independence.get("identity_assurance_level")
    if ial is not None:
        if str(ial) not in IAL_VALUES:
            raise DecisionValidationError(
                f"independence.identity_assurance_level invalid: {ial!r}"
            )
        if provenance_ial is not None and str(ial) != str(provenance_ial):
            raise DecisionValidationError(
                "independence.identity_assurance_level "
                f"{ial!r} inconsistent with provenance {provenance_ial!r}"
            )

    blinding = independence.get("blinding_condition")
    if blinding not in BLINDING_VALUES:
        raise DecisionValidationError(
            f"independence.blinding_condition must be one of {sorted(BLINDING_VALUES)}"
        )
    saw = independence.get("saw_model_recommendations")
    if not isinstance(saw, bool):
        raise DecisionValidationError(
            "independence.saw_model_recommendations must be a boolean"
        )

    # Policy: blinded ⇒ saw_model_recommendations must be false.
    if blinding == "blinded" and saw is True:
        raise DecisionValidationError(
            "independence inconsistency: blinding_condition='blinded' requires "
            "saw_model_recommendations=false"
        )
    if policy_requires_blinded and blinding != "blinded":
        raise DecisionValidationError(
            "policy requires blinding_condition='blinded'"
        )
    if policy_requires_blinded and saw is not False:
        raise DecisionValidationError(
            "policy requires blinded review with saw_model_recommendations=false"
        )

    if not independence.get("actual_scope_of_review"):
        raise DecisionValidationError(
            "independence.actual_scope_of_review is required and must be non-empty"
        )
    if not isinstance(independence.get("required_expertise"), list):
        raise DecisionValidationError("independence.required_expertise must be a list")


def policy_requires_blinded_review(packet: dict[str, Any] | None) -> bool:
    """True when packet/policy asserts blinded review is mandatory."""
    if not packet:
        return False
    mode = resolve_review_mode(packet=packet)
    if mode == "prospective_blinded_shadow":
        return True
    req = packet.get("review_request") or {}
    if req.get("require_blinded_review") is True:
        return True
    if str(req.get("blinding_condition") or "") == "blinded":
        return True
    policy = packet.get("independence_policy") or {}
    if isinstance(policy, dict) and policy.get("require_blinded") is True:
        return True
    return False


def attach_independence_to_reviewer(
    reviewer: dict[str, Any],
    *,
    packet: dict[str, Any] | None = None,
    identity_assurance_level: str | None = None,
    decided_at: str | None = None,
    enforce: bool | None = None,
) -> dict[str, Any]:
    """
    Return reviewer dict with independence inside the signed payload surface.

    When ``enforce`` is true (or auto-detected), incomplete blocks raise.
    When false, independence is attached only if the caller supplied it.
    """
    out = dict(reviewer)
    must = (
        requires_independence_enforcement(packet=packet)
        if enforce is None
        else enforce
    )
    has_independence = isinstance(out.get("independence"), dict) and bool(
        out.get("independence")
    )

    if must or has_independence:
        block = build_independence_block(
            out,
            packet=packet,
            identity_assurance_level=identity_assurance_level,
            decided_at=decided_at,
        )
        required_roles = None
        if packet:
            required_roles = list(
                (packet.get("review_request") or {}).get("required_review_roles") or []
            )
        validate_independence_block(
            block,
            reviewer_role=str(out.get("role") or block.get("role") or ""),
            required_review_roles=required_roles if must else None,
            provenance_ial=identity_assurance_level,
            require_conflict_declaration=must,
            policy_requires_blinded=policy_requires_blinded_review(packet)
            if must
            else False,
        )
        out["independence"] = block
        sync_legacy_conflict_flag(out)
    else:
        # Legacy readable path: preserve conflict_declared without fabricating independence.
        if "conflict_declared" in out:
            out["conflict_declared"] = bool(out["conflict_declared"])

    return out


def enforce_independence_for_signing(
    decision: dict[str, Any],
    *,
    packet: dict[str, Any] | None = None,
) -> None:
    """Refuse signing when production/execution-adjacent independence is incomplete."""
    reviewer = decision.get("reviewer") or {}
    must = requires_independence_enforcement(packet=packet, decision=decision)
    if not must:
        # Still validate consistency if a block is present.
        independence = reviewer.get("independence")
        if isinstance(independence, dict) and independence:
            validate_independence_block(
                independence,
                reviewer_role=str(reviewer.get("role") or ""),
                provenance_ial=(decision.get("provenance") or {}).get(
                    "identity_assurance_level"
                ),
                require_conflict_declaration=False,
                policy_requires_blinded=False,
            )
        return

    independence = reviewer.get("independence")
    if not isinstance(independence, dict) or not independence:
        raise DecisionValidationError(
            "Production / execution-adjacent signing requires reviewer.independence "
            f"({INDEPENDENCE_SCHEMA_VERSION}) inside the signed decision payload"
        )
    if not conflict_declaration_present(reviewer):
        raise DecisionValidationError(
            "Conflict declaration missing on production / execution-adjacent path"
        )
    validate_independence_block(
        independence,
        reviewer_role=str(reviewer.get("role") or ""),
        required_review_roles=list(
            ((packet or {}).get("review_request") or {}).get("required_review_roles")
            or []
        )
        or None,
        provenance_ial=(decision.get("provenance") or {}).get(
            "identity_assurance_level"
        ),
        require_conflict_declaration=True,
        policy_requires_blinded=policy_requires_blinded_review(packet),
    )


def enforce_independence_for_verification(
    decision: dict[str, Any],
    packet: dict[str, Any],
    *,
    verified_ial: str | None = None,
) -> None:
    """Grant-path gate: production / execution-adjacent require complete independence."""
    must = requires_independence_enforcement(packet=packet, decision=decision)
    reviewer = decision.get("reviewer") or {}
    independence = reviewer.get("independence")

    if not must:
        if isinstance(independence, dict) and independence:
            validate_independence_block(
                independence,
                reviewer_role=str(reviewer.get("role") or ""),
                provenance_ial=verified_ial
                or (decision.get("provenance") or {}).get("identity_assurance_level"),
                require_conflict_declaration=False,
            )
        return

    if not isinstance(independence, dict) or not independence:
        raise DecisionValidationError(
            "Production / execution-adjacent verification requires reviewer.independence"
        )
    if not conflict_declaration_present(reviewer):
        raise DecisionValidationError(
            "Conflict declaration missing on production / execution-adjacent path"
        )

    required_roles = list(
        (packet.get("review_request") or {}).get("required_review_roles") or []
    )
    validate_independence_block(
        independence,
        reviewer_role=str(reviewer.get("role") or ""),
        required_review_roles=required_roles or None,
        provenance_ial=verified_ial
        or (decision.get("provenance") or {}).get("identity_assurance_level"),
        require_conflict_declaration=True,
        policy_requires_blinded=policy_requires_blinded_review(packet),
    )


__all__ = [
    "BLINDING_VALUES",
    "EXECUTION_ADJACENT_REVIEW_MODES",
    "INDEPENDENCE_SCHEMA_VERSION",
    "RELATIONSHIP_VALUES",
    "attach_independence_to_reviewer",
    "build_independence_block",
    "conflict_declaration_present",
    "enforce_independence_for_signing",
    "enforce_independence_for_verification",
    "legacy_conflict_declared",
    "policy_requires_blinded_review",
    "requires_independence_enforcement",
    "resolve_review_mode",
    "sync_legacy_conflict_flag",
    "validate_independence_block",
]
