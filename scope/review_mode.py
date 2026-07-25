"""Pilot review modes and grant-issuance enforcement (SCOPE-AS-03).

Modes are first-class on packet, session, queue entry, and decision.
Unset mode in production defaults to ``read_only_operational`` (fail closed),
never silent grant enablement. See ADR-0005.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

import yaml

from scope.config import is_production_mode
from scope.errors import DecisionValidationError, GrantValidationError

REVIEW_MODE_SCHEMA_VERSION = "scope-review-mode-v1"

RETROSPECTIVE_SIMULATED = "retrospective_simulated"
PROSPECTIVE_BLINDED_SHADOW = "prospective_blinded_shadow"
READ_ONLY_OPERATIONAL = "read_only_operational"
EXECUTION_ADJACENT_APPROVAL = "execution_adjacent_approval"
BOUNDED_EXECUTION_GRANT = "bounded_execution_grant"

REVIEW_MODES: frozenset[str] = frozenset(
    {
        RETROSPECTIVE_SIMULATED,
        PROSPECTIVE_BLINDED_SHADOW,
        READ_ONLY_OPERATIONAL,
        EXECUTION_ADJACENT_APPROVAL,
        BOUNDED_EXECUTION_GRANT,
    }
)

# Modes 1–3: no authorizing grant path; decisions may be labeled non_authorizing.
NON_AUTHORIZING_REVIEW_MODES: frozenset[str] = frozenset(
    {
        RETROSPECTIVE_SIMULATED,
        PROSPECTIVE_BLINDED_SHADOW,
        READ_ONLY_OPERATIONAL,
    }
)

# Modes that authorize or sit adjacent to execution (shared with independence gates).
EXECUTION_ADJACENT_REVIEW_MODES: frozenset[str] = frozenset(
    {
        EXECUTION_ADJACENT_APPROVAL,
        BOUNDED_EXECUTION_GRANT,
    }
)

AUTHORIZING_REVIEW_MODES: frozenset[str] = frozenset(
    {
        EXECUTION_ADJACENT_APPROVAL,
        BOUNDED_EXECUTION_GRANT,
    }
)

PRODUCTION_DEFAULT_REVIEW_MODE = READ_ONLY_OPERATIONAL

# Built-in mode-4 policy table (fail-closed defaults; YAML may only tighten).
_DEFAULT_MODE4_ALLOWED_FAMILIES: frozenset[str] = frozenset(
    {
        "interpretation",
        "recommendation",
        "protocol",
        "experiment_plan",
        "queue",
        "permissions",
        "publication",
        "memory",
    }
)
_DEFAULT_MODE4_MAX_RESPONSIBILITY = "R4_methodological_modification"

AUTHORIZATION_STATUS_NON_AUTHORIZING = "non_authorizing"
AUTHORIZATION_STATUS_AUTHORIZING = "authorizing"


def normalize_review_mode(value: Any) -> str:
    """Return a known review_mode or raise (fail closed on unknown)."""
    if value is None or (isinstance(value, str) and not value.strip()):
        raise GrantValidationError(
            "review_mode is required when resolving an explicit mode; "
            f"known modes: {sorted(REVIEW_MODES)}"
        )
    mode = str(value).strip()
    if mode not in REVIEW_MODES:
        raise GrantValidationError(
            f"Unknown review_mode '{mode}' (fail closed); "
            f"known modes: {sorted(REVIEW_MODES)}"
        )
    return mode


def _raw_mode_from_sources(
    *,
    packet: Mapping[str, Any] | None = None,
    decision: Mapping[str, Any] | None = None,
    session: Mapping[str, Any] | None = None,
    queue_entry: Mapping[str, Any] | None = None,
    review_mode: str | None = None,
) -> str | None:
    if review_mode is not None and str(review_mode).strip():
        return str(review_mode).strip()
    for source in (decision, session, queue_entry, packet):
        if not source:
            continue
        raw = source.get("review_mode")
        if raw is not None and str(raw).strip():
            return str(raw).strip()
    if packet:
        req = packet.get("review_request") or {}
        if isinstance(req, Mapping):
            raw = req.get("review_mode")
            if raw is not None and str(raw).strip():
                return str(raw).strip()
    return None


def resolve_review_mode(
    *,
    packet: Mapping[str, Any] | None = None,
    decision: Mapping[str, Any] | None = None,
    session: Mapping[str, Any] | None = None,
    queue_entry: Mapping[str, Any] | None = None,
    review_mode: str | None = None,
    apply_production_default: bool = True,
) -> str | None:
    """
    Resolve review_mode from explicit arg or artifacts.

    Unknown values fail closed. When unset and ``SCOPE_PRODUCTION_MODE`` is
    active with ``apply_production_default``, returns ``read_only_operational``.
    Outside production, unset remains ``None`` (dev grants may proceed).
    """
    raw = _raw_mode_from_sources(
        packet=packet,
        decision=decision,
        session=session,
        queue_entry=queue_entry,
        review_mode=review_mode,
    )
    if raw is not None:
        return normalize_review_mode(raw)
    if apply_production_default and is_production_mode():
        return PRODUCTION_DEFAULT_REVIEW_MODE
    return None


def effective_review_mode_for_grant(
    *,
    packet: Mapping[str, Any] | None = None,
    decision: Mapping[str, Any] | None = None,
    session: Mapping[str, Any] | None = None,
    queue_entry: Mapping[str, Any] | None = None,
    review_mode: str | None = None,
) -> str | None:
    """
    Mode used for grant gates.

    Packet is authoritative when present. Production unset →
    ``read_only_operational`` (never silent grant enablement). Outside
    production, unset remains ``None`` so legacy/dev grant paths keep working
    until callers stamp an explicit mode.
    """
    # Prefer packet as source of truth for the review chain.
    if packet is not None:
        packet_raw = packet.get("review_mode")
        if packet_raw is not None and str(packet_raw).strip():
            return normalize_review_mode(packet_raw)
        req = packet.get("review_request") or {}
        if isinstance(req, Mapping):
            req_raw = req.get("review_mode")
            if req_raw is not None and str(req_raw).strip():
                return normalize_review_mode(req_raw)

    return resolve_review_mode(
        packet=packet,
        decision=decision,
        session=session,
        queue_entry=queue_entry,
        review_mode=review_mode,
        apply_production_default=True,
    )


def default_review_mode_for_new_packet(explicit: str | None = None) -> str | None:
    """
    Mode stamped on new packets.

    Explicit value is validated. Unset in production → read_only_operational.
    Unset outside production → None (omit field; grant path still fail-closes).
    """
    if explicit is not None and str(explicit).strip():
        return normalize_review_mode(explicit)
    if is_production_mode():
        return PRODUCTION_DEFAULT_REVIEW_MODE
    return None


def is_non_authorizing_mode(mode: str | None) -> bool:
    if mode is None:
        return True
    return normalize_review_mode(mode) in NON_AUTHORIZING_REVIEW_MODES


def grants_permitted(mode: str | None) -> bool:
    if mode is None:
        return False
    return normalize_review_mode(mode) in AUTHORIZING_REVIEW_MODES


@lru_cache(maxsize=8)
def _load_mode4_policy(policy_dir: str | None) -> dict[str, Any]:
    allowed = set(_DEFAULT_MODE4_ALLOWED_FAMILIES)
    max_ceiling = _DEFAULT_MODE4_MAX_RESPONSIBILITY
    if policy_dir:
        path = Path(policy_dir) / "review_mode_grant_policy.yaml"
        if path.is_file():
            with path.open(encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            modes = data.get("modes") or {}
            mode4 = modes.get(EXECUTION_ADJACENT_APPROVAL) or {}
            fams = mode4.get("allowed_families")
            if isinstance(fams, list) and fams:
                # Tighten only: intersection with built-in allowlist.
                allowed &= {str(f) for f in fams}
            ceiling = mode4.get("max_responsibility_ceiling")
            if isinstance(ceiling, str) and ceiling.strip():
                max_ceiling = ceiling.strip()
            # Never allow execution family via YAML expansion.
            allowed.discard("execution")
    return {
        "allowed_families": frozenset(allowed),
        "max_responsibility_ceiling": max_ceiling,
    }


def mode4_grant_policy(policy_dir: str | Path | None = None) -> dict[str, Any]:
    """Return mode-4 family allowlist and responsibility ceiling cap."""
    key = str(Path(policy_dir).resolve()) if policy_dir else None
    return dict(_load_mode4_policy(key))


def _responsibility_rank_value(level: str) -> int:
    from scope.contract_loader import responsibility_rank

    ranks = responsibility_rank()
    if level not in ranks:
        raise GrantValidationError(
            f"Unknown responsibility_ceiling '{level}' for review_mode policy"
        )
    return int(ranks[level])


def _envelope_from_decision(decision: Mapping[str, Any]) -> dict[str, Any] | None:
    body = decision.get("decision") or {}
    if not isinstance(body, Mapping):
        return None
    env = body.get("approved_authorization_envelope") or body.get("authorization_envelope")
    return dict(env) if isinstance(env, Mapping) else None


def assert_modes_consistent(
    *,
    packet: Mapping[str, Any],
    decision: Mapping[str, Any] | None = None,
    session: Mapping[str, Any] | None = None,
    queue_entry: Mapping[str, Any] | None = None,
) -> str | None:
    """
    Packet mode is authoritative; other artifacts must match when set.

    Prevents replaying shadow-labeled decisions into a mode-5 packet without
    a new packet revision and re-review.
    """
    packet_mode = effective_review_mode_for_grant(packet=packet)

    for label, artifact in (
        ("decision", decision),
        ("session", session),
        ("queue_entry", queue_entry),
    ):
        if not artifact:
            continue
        raw = artifact.get("review_mode")
        if raw is None or not str(raw).strip():
            continue
        other = normalize_review_mode(raw)
        if packet_mode is None:
            raise GrantValidationError(
                f"review_mode isolation: {label} has mode '{other}' but packet "
                "has no review_mode; refuse grant (fail closed)"
            )
        if other != packet_mode:
            raise GrantValidationError(
                f"review_mode isolation: {label} mode '{other}' does not match "
                f"packet mode '{packet_mode}'; shadow/non-authorizing artifacts "
                "cannot authorize a different mode without a new packet revision "
                "and re-review"
            )
    return packet_mode


def enforce_mode2_blinding(decision: Mapping[str, Any], *, mode: str) -> None:
    """Mode 2 requires blinding_condition=blinded on the decision."""
    if mode != PROSPECTIVE_BLINDED_SHADOW:
        return
    reviewer = decision.get("reviewer") or {}
    independence = reviewer.get("independence") if isinstance(reviewer, Mapping) else None
    blinding = None
    if isinstance(independence, Mapping):
        blinding = independence.get("blinding_condition")
    if blinding != "blinded":
        raise DecisionValidationError(
            "review_mode 'prospective_blinded_shadow' requires "
            "reviewer.independence.blinding_condition='blinded'"
        )


def label_decision_authorization_status(
    decision: dict[str, Any],
    *,
    mode: str | None,
) -> dict[str, Any]:
    """Stamp authorizing vs non_authorizing on decision artifacts."""
    if mode is None or is_non_authorizing_mode(mode):
        decision["authorization_status"] = AUTHORIZATION_STATUS_NON_AUTHORIZING
    else:
        decision["authorization_status"] = AUTHORIZATION_STATUS_AUTHORIZING
    if mode:
        decision["review_mode"] = mode
    return decision


def enforce_review_mode_for_grant(
    *,
    packet: Mapping[str, Any],
    decision: Mapping[str, Any],
    session: Mapping[str, Any] | None = None,
    queue_entry: Mapping[str, Any] | None = None,
    envelope: Mapping[str, Any] | None = None,
    policy_dir: str | Path | None = None,
) -> str | None:
    """
    Fail-closed grant gate for all review modes.

    Modes 1–3 raise. Mode 4 allows only non-execution families under the
    responsibility ceiling. Mode 5 allows the full institutional path.
    Unset outside production returns ``None`` (legacy/dev allow). Unset in
    production is resolved to ``read_only_operational`` and raises.
    """
    mode = assert_modes_consistent(
        packet=packet,
        decision=decision,
        session=session,
        queue_entry=queue_entry,
    )
    if mode is None:
        return None

    # Reject replaying a non-authorizing decision into an authorizing packet.
    decision_status = decision.get("authorization_status")
    if (
        mode in AUTHORIZING_REVIEW_MODES
        and decision_status == AUTHORIZATION_STATUS_NON_AUTHORIZING
    ):
        raise GrantValidationError(
            "review_mode isolation: decision is labeled non_authorizing and "
            f"cannot issue a grant under '{mode}'; create a new packet revision "
            "with an authorizing review_mode and re-review"
        )

    decision_mode_raw = decision.get("review_mode")
    if (
        decision_mode_raw
        and normalize_review_mode(decision_mode_raw) in NON_AUTHORIZING_REVIEW_MODES
        and mode in AUTHORIZING_REVIEW_MODES
    ):
        raise GrantValidationError(
            "review_mode isolation: decision review_mode "
            f"'{decision_mode_raw}' cannot authorize under packet mode "
            f"'{mode}' without a new packet revision and re-review"
        )

    if mode in NON_AUTHORIZING_REVIEW_MODES:
        raise GrantValidationError(
            f"review_mode '{mode}' does not permit grant issuance "
            "(modes retrospective_simulated / prospective_blinded_shadow / "
            "read_only_operational are non-authorizing)"
        )

    if mode == BOUNDED_EXECUTION_GRANT:
        return mode

    if mode == EXECUTION_ADJACENT_APPROVAL:
        env = envelope if envelope is not None else _envelope_from_decision(decision)
        if not env:
            raise GrantValidationError(
                "execution_adjacent_approval grants require an approved "
                "authorization envelope for family/ceiling checks"
            )
        family = str(env.get("family") or "")
        ceiling = str(env.get("responsibility_ceiling") or "")
        policy = mode4_grant_policy(policy_dir)
        allowed: frozenset[str] = policy["allowed_families"]
        max_ceiling = str(policy["max_responsibility_ceiling"])
        if family == "execution" or not family or family not in allowed:
            raise GrantValidationError(
                f"review_mode 'execution_adjacent_approval' forbids family "
                f"'{family or '<missing>'}'; allowed non-execution families: "
                f"{sorted(allowed)}"
            )
        if not ceiling:
            raise GrantValidationError(
                "execution_adjacent_approval requires responsibility_ceiling on envelope"
            )
        if _responsibility_rank_value(ceiling) > _responsibility_rank_value(max_ceiling):
            raise GrantValidationError(
                f"review_mode 'execution_adjacent_approval' responsibility_ceiling "
                f"'{ceiling}' exceeds policy max '{max_ceiling}'"
            )
        return mode

    raise GrantValidationError(f"Unhandled review_mode '{mode}' (fail closed)")


def enforce_review_mode_for_decision(
    packet: Mapping[str, Any],
    decision: Mapping[str, Any],
) -> None:
    """Decision-path checks (mode 2 blinding; unknown mode fail closed)."""
    mode = resolve_review_mode(packet=packet, decision=decision, apply_production_default=False)
    if mode is None and is_production_mode():
        mode = PRODUCTION_DEFAULT_REVIEW_MODE
    if mode is None:
        return
    enforce_mode2_blinding(decision, mode=mode)


__all__ = [
    "AUTHORIZATION_STATUS_AUTHORIZING",
    "AUTHORIZATION_STATUS_NON_AUTHORIZING",
    "AUTHORIZING_REVIEW_MODES",
    "BOUNDED_EXECUTION_GRANT",
    "EXECUTION_ADJACENT_APPROVAL",
    "EXECUTION_ADJACENT_REVIEW_MODES",
    "NON_AUTHORIZING_REVIEW_MODES",
    "PRODUCTION_DEFAULT_REVIEW_MODE",
    "PROSPECTIVE_BLINDED_SHADOW",
    "READ_ONLY_OPERATIONAL",
    "RETROSPECTIVE_SIMULATED",
    "REVIEW_MODES",
    "REVIEW_MODE_SCHEMA_VERSION",
    "assert_modes_consistent",
    "default_review_mode_for_new_packet",
    "effective_review_mode_for_grant",
    "enforce_review_mode_for_decision",
    "enforce_review_mode_for_grant",
    "grants_permitted",
    "is_non_authorizing_mode",
    "label_decision_authorization_status",
    "mode4_grant_policy",
    "normalize_review_mode",
    "resolve_review_mode",
]
