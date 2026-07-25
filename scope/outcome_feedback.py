"""Append-only outcome links and reviewer reflections (SCOPE-AS-06).

Outcomes and reflections bind to immutable decision/grant digests via
``action_chain_id`` and content hashes. Engine APIs append ledger events only;
they never patch signed decision or grant bytes. Quality aggregates (AS-07) may
consume stable ``outcome_link`` / ``reviewer_reflection`` event types later.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Any, Iterable, Iterator, Mapping, cast

from scope.errors import DecisionValidationError, GrantValidationError, OutcomeFeedbackError
from scope.hash import attach_hash, verify_hash
from scope.ids import new_artifact_id, utc_now_iso

OUTCOME_LINK_SCHEMA_VERSION = "scope-outcome-link-v1"
REVIEWER_REFLECTION_SCHEMA_VERSION = "scope-reviewer-reflection-v1"

EVENT_OUTCOME_LINK = "outcome_link"
EVENT_REVIEWER_REFLECTION = "reviewer_reflection"

OUTCOME_FEEDBACK_EVENT_TYPES = frozenset(
    {EVENT_OUTCOME_LINK, EVENT_REVIEWER_REFLECTION}
)

OUTCOME_CLASSES = frozenset(
    {
        "execution_succeeded",
        "execution_failed",
        "execution_partial",
        "not_observed",
        "indeterminate",
        "proxy_inappropriate_approval",
        "proxy_unnecessary_denial",
    }
)

_SHA256_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

__all__ = [
    "EVENT_OUTCOME_LINK",
    "EVENT_REVIEWER_REFLECTION",
    "FrozenDecisionDict",
    "OUTCOME_CLASSES",
    "OUTCOME_FEEDBACK_EVENT_TYPES",
    "OUTCOME_LINK_SCHEMA_VERSION",
    "REVIEWER_REFLECTION_SCHEMA_VERSION",
    "assert_decision_unmutated",
    "build_outcome_link",
    "build_reviewer_reflection",
    "freeze_decision",
    "is_frozen_decision",
    "iter_outcome_link_events",
    "iter_reviewer_reflection_events",
    "new_outcome_link_id",
    "new_reflection_id",
    "reject_decision_mutation_after_outcome",
    "thaw_decision",
    "validate_outcome_link_bindings",
    "validate_reflection_bindings",
]


class FrozenDecisionDict(dict):
    """Dict subclass that rejects mutation after ``freeze()`` (outcome binding)."""

    __slots__ = ("_frozen",)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        object.__setattr__(self, "_frozen", False)

    def freeze(self) -> FrozenDecisionDict:
        object.__setattr__(self, "_frozen", True)
        return self

    @property
    def frozen(self) -> bool:
        return bool(getattr(self, "_frozen", False))

    def _reject(self) -> None:
        if getattr(self, "_frozen", False):
            raise TypeError("Decision is immutable after outcome link")

    def __setitem__(self, key: Any, value: Any) -> None:
        self._reject()
        super().__setitem__(key, value)

    def __delitem__(self, key: Any) -> None:
        self._reject()
        super().__delitem__(key)

    def clear(self) -> None:
        self._reject()
        super().clear()

    def pop(self, *args: Any) -> Any:
        self._reject()
        return super().pop(*args)

    def popitem(self) -> Any:
        self._reject()
        return super().popitem()

    def setdefault(self, *args: Any) -> Any:
        self._reject()
        return super().setdefault(*args)

    def update(self, *args: Any, **kwargs: Any) -> None:
        self._reject()
        super().update(*args, **kwargs)


def new_outcome_link_id() -> str:
    return new_artifact_id("SCOPE-OUT")


def new_reflection_id() -> str:
    return new_artifact_id("SCOPE-REFL")


def _deep_freeze(value: Any) -> Any:
    if isinstance(value, dict):
        frozen = FrozenDecisionDict({k: _deep_freeze(v) for k, v in value.items()})
        return frozen.freeze()
    if isinstance(value, list):
        return tuple(_deep_freeze(v) for v in value)
    if isinstance(value, tuple):
        return tuple(_deep_freeze(v) for v in value)
    return value


def freeze_decision(decision: Mapping[str, Any]) -> FrozenDecisionDict:
    """Return a deeply frozen decision mapping that rejects mutation."""
    return cast(FrozenDecisionDict, _deep_freeze(dict(decision)))


def thaw_decision(decision: Mapping[str, Any]) -> dict[str, Any]:
    """Deep-copy a (possibly frozen) decision into a plain mutable dict."""

    def _thaw(value: Any) -> Any:
        if isinstance(value, MappingProxyType) or isinstance(value, FrozenDecisionDict):
            return {k: _thaw(v) for k, v in value.items()}
        if isinstance(value, Mapping) and not isinstance(value, dict):
            return {k: _thaw(v) for k, v in value.items()}
        if isinstance(value, dict):
            return {k: _thaw(v) for k, v in value.items()}
        if isinstance(value, tuple):
            return [_thaw(v) for v in value]
        if isinstance(value, list):
            return [_thaw(v) for v in value]
        return value

    return cast(dict[str, Any], _thaw(decision))


def is_frozen_decision(decision: Mapping[str, Any]) -> bool:
    return isinstance(decision, FrozenDecisionDict) and decision.frozen


def _require_uuid4(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or not _UUID4_RE.match(value):
        raise OutcomeFeedbackError(f"{field} must be UUID4 (fail closed)")
    return value


def _require_sha256(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise OutcomeFeedbackError(f"{field} must be sha256 digest (fail closed)")
    return value


def assert_decision_unmutated(
    decision: Mapping[str, Any],
    *,
    expected_decision_hash: str,
) -> None:
    """Reject when decision bytes no longer match the bound ``decision_hash``."""
    body = thaw_decision(decision)
    claimed = body.get("decision_hash")
    if claimed != expected_decision_hash:
        raise DecisionValidationError(
            "decision_hash mismatch vs outcome binding (decision mutation rejected)"
        )
    if "decision_hash" not in body or not verify_hash(body, "decision_hash"):
        raise DecisionValidationError(
            "decision bytes mutated after outcome link (hash verification failed)"
        )


def reject_decision_mutation_after_outcome(
    decision: Mapping[str, Any],
    events: Iterable[Mapping[str, Any]],
) -> None:
    """
    Fail closed when a decision referenced by an outcome_link no longer verifies
    to the linked ``decision_hash``.
    """
    decision_id = decision.get("decision_id")
    if not isinstance(decision_id, str) or not decision_id:
        raise DecisionValidationError("decision_id required for outcome mutation check")
    for event in events:
        if event.get("event_type") != EVENT_OUTCOME_LINK:
            continue
        meta = event.get("metadata") or {}
        if not isinstance(meta, Mapping):
            continue
        if meta.get("decision_id") != decision_id and event.get("decision_id") != decision_id:
            continue
        expected = meta.get("decision_hash")
        if not isinstance(expected, str) or not expected:
            raise OutcomeFeedbackError(
                "outcome_link missing decision_hash (fail closed)"
            )
        assert_decision_unmutated(decision, expected_decision_hash=expected)
        return


def validate_outcome_link_bindings(
    *,
    decision: Mapping[str, Any],
    grant: Mapping[str, Any] | None,
    action_chain_id: str,
    decision_hash: str,
    grant_hash: str | None,
) -> None:
    """Fail closed on chain / digest mismatches; never rewrite decision/grant."""
    body = thaw_decision(decision)
    _require_uuid4(action_chain_id, field="action_chain_id")
    _require_sha256(decision_hash, field="decision_hash")

    dec_chain = body.get("action_chain_id")
    if dec_chain is None:
        raise OutcomeFeedbackError(
            "decision missing action_chain_id (fail closed)"
        )
    if str(dec_chain) != str(action_chain_id):
        raise OutcomeFeedbackError(
            "outcome_link action_chain_id mismatch vs decision (fail closed)"
        )

    assert_decision_unmutated(body, expected_decision_hash=decision_hash)

    if grant is None:
        if grant_hash is not None:
            raise OutcomeFeedbackError(
                "grant_hash provided without grant artifact (fail closed)"
            )
        return

    from scope.grant_finalizer import thaw_grant

    gbody = thaw_grant(grant)
    g_hash = gbody.get("grant_hash")
    if not isinstance(g_hash, str) or not verify_hash(gbody, "grant_hash"):
        raise GrantValidationError(
            "grant bytes invalid or mutated (hash verification failed)"
        )
    if grant_hash is not None and g_hash != grant_hash:
        raise OutcomeFeedbackError(
            "outcome_link grant_hash mismatch vs grant (fail closed)"
        )
    source = gbody.get("source") or {}
    g_chain = source.get("action_chain_id") or gbody.get("action_chain_id")
    if g_chain is not None and str(g_chain) != str(action_chain_id):
        raise OutcomeFeedbackError(
            "outcome_link action_chain_id mismatch vs grant (fail closed)"
        )
    g_dec_hash = source.get("decision_hash")
    if g_dec_hash is not None and str(g_dec_hash) != str(decision_hash):
        raise OutcomeFeedbackError(
            "outcome_link decision_hash mismatch vs grant.source (fail closed)"
        )


def validate_reflection_bindings(
    *,
    decision: Mapping[str, Any],
    action_chain_id: str,
    decision_hash: str,
) -> None:
    body = thaw_decision(decision)
    _require_uuid4(action_chain_id, field="action_chain_id")
    _require_sha256(decision_hash, field="decision_hash")
    dec_chain = body.get("action_chain_id")
    if dec_chain is None:
        raise OutcomeFeedbackError(
            "decision missing action_chain_id (fail closed)"
        )
    if str(dec_chain) != str(action_chain_id):
        raise OutcomeFeedbackError(
            "reviewer_reflection action_chain_id mismatch vs decision (fail closed)"
        )
    assert_decision_unmutated(body, expected_decision_hash=decision_hash)


def _normalize_calibration_refs(
    refs: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if refs is None:
        return None
    if not isinstance(refs, Mapping):
        raise OutcomeFeedbackError("calibration_refs must be a mapping or null")
    out: dict[str, Any] = {
        "calibration_set_id": refs.get("calibration_set_id"),
        "calibration_label": refs.get("calibration_label"),
        "label_source": refs.get("label_source"),
    }
    flags = refs.get("proxy_flags")
    if flags is not None:
        if not isinstance(flags, (list, tuple)) or not all(
            isinstance(x, str) and x.strip() for x in flags
        ):
            raise OutcomeFeedbackError("calibration_refs.proxy_flags invalid")
        out["proxy_flags"] = list(flags)
    for key in ("calibration_set_id", "calibration_label", "label_source"):
        val = out.get(key)
        if val is not None and (not isinstance(val, str) or not str(val).strip()):
            raise OutcomeFeedbackError(
                f"calibration_refs.{key} empty when present (fail closed)"
            )
    return out


def build_outcome_link(
    *,
    decision: Mapping[str, Any],
    grant: Mapping[str, Any] | None = None,
    outcome_class: str,
    execution_run_id: str | None = None,
    scientific_memory_outcome_id: str | None = None,
    calibration_refs: Mapping[str, Any] | None = None,
    recorded_at: str | None = None,
    notes: str | None = None,
    outcome_link_id: str | None = None,
) -> dict[str, Any]:
    """Construct a hashed outcome_link artifact bound to decision/grant digests."""
    if outcome_class not in OUTCOME_CLASSES:
        raise OutcomeFeedbackError(
            f"unknown outcome_class {outcome_class!r} (fail closed)"
        )
    body = thaw_decision(decision)
    decision_id = body.get("decision_id")
    if not isinstance(decision_id, str) or not decision_id.strip():
        raise OutcomeFeedbackError("decision_id required on decision (fail closed)")
    decision_hash = body.get("decision_hash")
    if not isinstance(decision_hash, str):
        raise OutcomeFeedbackError("decision_hash required on decision (fail closed)")
    action_chain_id = body.get("action_chain_id")
    if not isinstance(action_chain_id, str):
        raise OutcomeFeedbackError("action_chain_id required on decision (fail closed)")

    grant_id: str | None = None
    grant_hash: str | None = None
    if grant is not None:
        from scope.grant_finalizer import thaw_grant

        gbody = thaw_grant(grant)
        grant_id = gbody.get("grant_id")
        grant_hash = gbody.get("grant_hash")
        if not isinstance(grant_id, str) or not grant_id.strip():
            raise OutcomeFeedbackError("grant_id required when grant provided")
        if not isinstance(grant_hash, str):
            raise OutcomeFeedbackError("grant_hash required when grant provided")

    if scientific_memory_outcome_id is not None:
        if not isinstance(scientific_memory_outcome_id, str) or not (
            scientific_memory_outcome_id.strip()
        ):
            raise OutcomeFeedbackError(
                "scientific_memory_outcome_id referenced but missing/empty (fail closed)"
            )

    if execution_run_id is not None:
        if not isinstance(execution_run_id, str) or not execution_run_id.strip():
            raise OutcomeFeedbackError(
                "execution_run_id referenced but missing/empty (fail closed)"
            )

    validate_outcome_link_bindings(
        decision=body,
        grant=grant,
        action_chain_id=action_chain_id,
        decision_hash=decision_hash,
        grant_hash=grant_hash,
    )

    artifact: dict[str, Any] = {
        "schema_version": OUTCOME_LINK_SCHEMA_VERSION,
        "outcome_link_id": outcome_link_id or new_outcome_link_id(),
        "action_chain_id": action_chain_id,
        "decision_id": decision_id,
        "decision_hash": decision_hash,
        "grant_id": grant_id,
        "grant_hash": grant_hash,
        "execution_run_id": execution_run_id,
        "scientific_memory_outcome_id": scientific_memory_outcome_id,
        "calibration_refs": _normalize_calibration_refs(calibration_refs),
        "outcome_class": outcome_class,
        "recorded_at": recorded_at or utc_now_iso(),
        "notes": notes,
    }
    return attach_hash(artifact, "outcome_hash")


def build_reviewer_reflection(
    *,
    decision: Mapping[str, Any],
    reflection_body: Mapping[str, Any] | str,
    reviewer_id: str | None = None,
    reflected_at: str | None = None,
    reflection_id: str | None = None,
) -> dict[str, Any]:
    """Construct a hashed reflection pointing at the original decision_hash."""
    body = thaw_decision(decision)
    decision_id = body.get("decision_id")
    if not isinstance(decision_id, str) or not decision_id.strip():
        raise OutcomeFeedbackError("decision_id required on decision (fail closed)")
    decision_hash = body.get("decision_hash")
    if not isinstance(decision_hash, str):
        raise OutcomeFeedbackError("decision_hash required on decision (fail closed)")
    action_chain_id = body.get("action_chain_id")
    if not isinstance(action_chain_id, str):
        raise OutcomeFeedbackError("action_chain_id required on decision (fail closed)")

    rid = reviewer_id or (body.get("reviewer") or {}).get("reviewer_id")
    if not isinstance(rid, str) or not rid.strip():
        raise OutcomeFeedbackError("reviewer_id required for reflection (fail closed)")

    if isinstance(reflection_body, str):
        if not reflection_body.strip():
            raise OutcomeFeedbackError("reflection_body summary required (fail closed)")
        normalized_body: dict[str, Any] = {"summary": reflection_body.strip()}
    elif isinstance(reflection_body, Mapping):
        summary = reflection_body.get("summary")
        if not isinstance(summary, str) or not summary.strip():
            raise OutcomeFeedbackError("reflection_body.summary required (fail closed)")
        normalized_body = {
            "summary": summary.strip(),
            "detail": reflection_body.get("detail"),
            "would_decide_differently": reflection_body.get("would_decide_differently"),
        }
        lessons = reflection_body.get("lessons")
        if lessons is not None:
            if not isinstance(lessons, (list, tuple)) or not all(
                isinstance(x, str) for x in lessons
            ):
                raise OutcomeFeedbackError("reflection_body.lessons invalid")
            normalized_body["lessons"] = list(lessons)
    else:
        raise OutcomeFeedbackError("reflection_body must be str or mapping")

    validate_reflection_bindings(
        decision=body,
        action_chain_id=action_chain_id,
        decision_hash=decision_hash,
    )

    artifact: dict[str, Any] = {
        "schema_version": REVIEWER_REFLECTION_SCHEMA_VERSION,
        "reflection_id": reflection_id or new_reflection_id(),
        "action_chain_id": action_chain_id,
        "decision_id": decision_id,
        "decision_hash": decision_hash,
        "reviewer_id": rid,
        "reflected_at": reflected_at or utc_now_iso(),
        "reflection_body": normalized_body,
    }
    return attach_hash(artifact, "reflection_hash")


def iter_outcome_link_events(
    events: Iterable[Mapping[str, Any]],
) -> Iterator[Mapping[str, Any]]:
    """Stable AS-07 hook: yield ledger events of type ``outcome_link``."""
    for event in events:
        if event.get("event_type") == EVENT_OUTCOME_LINK:
            yield event


def iter_reviewer_reflection_events(
    events: Iterable[Mapping[str, Any]],
) -> Iterator[Mapping[str, Any]]:
    """Stable AS-07 hook: yield ledger events of type ``reviewer_reflection``."""
    for event in events:
        if event.get("event_type") == EVENT_REVIEWER_REFLECTION:
            yield event
