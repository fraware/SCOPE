"""Immutable packet finalization: canonicalize, digest artifacts, hash, freeze."""

from __future__ import annotations

import copy
import re
import uuid
from types import MappingProxyType
from typing import Any, Mapping, cast

from scope.errors import PacketValidationError, SchemaValidationError
from scope.hash import attach_hash, compute_hash, verify_hash

PACKET_FREEZE_PROFILE = "scope-packet-freeze-v1"
_SHA256_RE = re.compile(r"^sha256:[a-f0-9]{64}$")

__all__ = [
    "FinalizedPacket",
    "FrozenPacketDict",
    "PACKET_FREEZE_PROFILE",
    "build_artifact_digests",
    "finalize_packet",
    "freeze_packet",
    "is_frozen_packet",
    "is_legacy_packet",
    "is_uuid4",
    "require_frozen_packet",
    "require_action_chain_id",
    "revise_packet_body",
    "thaw_packet",
    "verify_artifact_digests",
    "verify_packet_integrity",
]


class FrozenPacketDict(dict):
    """Dict subclass that rejects mutation after ``freeze()``."""

    __slots__ = ("_frozen",)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        object.__setattr__(self, "_frozen", False)

    def freeze(self) -> FrozenPacketDict:
        object.__setattr__(self, "_frozen", True)
        return self

    @property
    def frozen(self) -> bool:
        return bool(getattr(self, "_frozen", False))

    def _reject(self) -> None:
        if getattr(self, "_frozen", False):
            raise TypeError("Finalized packet is immutable")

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


FinalizedPacket = FrozenPacketDict


def is_uuid4(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return parsed.version == 4


def _deep_freeze(value: Any) -> Any:
    if isinstance(value, dict):
        frozen = FrozenPacketDict({k: _deep_freeze(v) for k, v in value.items()})
        return frozen.freeze()
    if isinstance(value, list):
        return tuple(_deep_freeze(v) for v in value)
    if isinstance(value, tuple):
        return tuple(_deep_freeze(v) for v in value)
    return value


def freeze_packet(packet: Mapping[str, Any]) -> FinalizedPacket:
    """Return a deeply frozen packet mapping that rejects mutation."""
    return cast(FinalizedPacket, _deep_freeze(dict(packet)))


def thaw_packet(packet: Mapping[str, Any]) -> dict[str, Any]:
    """Deep-copy a (possibly frozen) packet into a plain mutable dict."""

    def _thaw(value: Any) -> Any:
        if isinstance(value, MappingProxyType) or isinstance(value, FrozenPacketDict):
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

    return cast(dict[str, Any], _thaw(packet))


def is_legacy_packet(packet: Mapping[str, Any]) -> bool:
    """True when the packet lacks the freeze-profile fields introduced in AS-01."""
    return packet.get("packet_freeze_profile") != PACKET_FREEZE_PROFILE


def is_frozen_packet(packet: Mapping[str, Any]) -> bool:
    """
    Return True when the packet carries freeze-profile fields and a verifying hash.

    In-memory ``FinalizedPacket`` instances are frozen when ``.frozen`` is set.
    Persistence round-trips are recognized by profile + integrity checks.
    """
    if isinstance(packet, FrozenPacketDict) and packet.frozen:
        return True
    if is_legacy_packet(packet):
        return False
    if not isinstance(packet.get("content_revision"), int) or packet["content_revision"] < 1:
        return False
    if not isinstance(packet.get("artifact_digests"), Mapping):
        return False
    if not is_uuid4(packet.get("action_chain_id")):
        return False
    body = thaw_packet(packet)
    return verify_hash(body, "packet_hash")


def require_action_chain_id(packet: Mapping[str, Any], *, context: str = "packet") -> str:
    chain_id = packet.get("action_chain_id")
    if not is_uuid4(chain_id):
        raise PacketValidationError(
            f"{context} requires action_chain_id (UUID4); missing or invalid"
        )
    return str(chain_id)


def require_frozen_packet(packet: Mapping[str, Any], *, context: str = "grant") -> None:
    if not is_frozen_packet(packet):
        raise PacketValidationError(
            f"{context} requires a freeze-profile packet "
            f"(profile={PACKET_FREEZE_PROFILE!r}) with verifying packet_hash"
        )
    verify_packet_integrity(packet)


def _digest_value(value: Any) -> str:
    if isinstance(value, Mapping):
        return compute_hash(dict(value))
    if isinstance(value, (list, tuple)):
        return compute_hash({"_list": list(value)})
    if isinstance(value, str) and _SHA256_RE.match(value):
        return value
    return compute_hash({"_value": value})


def build_artifact_digests(packet: Mapping[str, Any]) -> dict[str, str]:
    """
    Digest every artifact available to the reviewer.

    Upstream AKTA digests are copied when present (never re-canonicalized).
    Imported review artifacts (including VSA) are hashed from their packet bytes.
    """
    body = thaw_packet(packet)
    source = body.get("source") or {}
    digests: dict[str, str] = {}

    akta_record_hash = source.get("akta_record_hash")
    if isinstance(akta_record_hash, str) and _SHA256_RE.match(akta_record_hash):
        digests["akta_record"] = akta_record_hash
    review_trigger_hash = source.get("review_trigger_hash")
    if isinstance(review_trigger_hash, str) and _SHA256_RE.match(review_trigger_hash):
        digests["review_trigger"] = review_trigger_hash

    artifacts = body.get("review_artifacts") or {}
    if isinstance(artifacts, Mapping):
        for name, content in artifacts.items():
            key = f"review_artifacts.{name}"
            digests[key] = _digest_value(content)
            if name == "vsa_report":
                digests["vsa_evidence_bundle"] = digests[key]

    return digests


def verify_artifact_digests(packet: Mapping[str, Any]) -> None:
    """Fail closed when claimed digests do not match current artifact bytes."""
    body = thaw_packet(packet)
    claimed = body.get("artifact_digests")
    if not isinstance(claimed, Mapping):
        raise PacketValidationError("Freeze-profile packet requires artifact_digests")
    recomputed = build_artifact_digests(body)
    for key, digest in recomputed.items():
        expected = claimed.get(key)
        if expected != digest:
            raise PacketValidationError(
                f"artifact_digests mismatch for {key}: evidence substitution rejected"
            )
    # Reject stale claimed keys that no longer bind present artifacts when both
    # sides name the same logical artifact family.
    for key, expected in claimed.items():
        if key in recomputed:
            continue
        if key.startswith("review_artifacts.") or key in (
            "akta_record",
            "review_trigger",
            "vsa_evidence_bundle",
        ):
            raise PacketValidationError(
                f"artifact_digests claims missing artifact {key}"
            )
        if not isinstance(expected, str) or not _SHA256_RE.match(expected):
            raise PacketValidationError(f"artifact_digests.{key} must be sha256: digest")


def verify_packet_integrity(packet: Mapping[str, Any]) -> None:
    body = thaw_packet(packet)
    if not body.get("packet_hash"):
        raise PacketValidationError("Packet missing packet_hash")
    if not verify_hash(body, "packet_hash"):
        raise PacketValidationError(
            "packet_hash does not match canonical recomputation"
        )
    if not is_legacy_packet(body):
        verify_artifact_digests(body)


def finalize_packet(draft: Mapping[str, Any]) -> FinalizedPacket:
    """
    Single writer finalization path: digests → hash → deep-freeze.

    ``packet_version`` must already be the package version. ``content_revision``
    defaults to 1 when absent. ``action_chain_id`` is required (UUID4).
    """
    complete = thaw_packet(draft)
    for field_name in ("packet_hash",):
        complete.pop(field_name, None)

    chain_id = complete.get("action_chain_id")
    if not is_uuid4(chain_id):
        raise PacketValidationError(
            "Packet finalization requires action_chain_id (UUID4)"
        )

    if "content_revision" not in complete:
        complete["content_revision"] = 1
    revision = complete["content_revision"]
    if not isinstance(revision, int) or isinstance(revision, bool) or revision < 1:
        raise PacketValidationError("content_revision must be an integer >= 1")

    complete["packet_freeze_profile"] = PACKET_FREEZE_PROFILE
    complete["artifact_digests"] = build_artifact_digests(complete)

    vsa = (complete.get("review_artifacts") or {}).get("vsa_report")
    source = dict(complete.get("source") or {})
    if vsa is not None:
        vsa_digest = complete["artifact_digests"].get("vsa_evidence_bundle")
        if not vsa_digest:
            raise PacketValidationError(
                "VSA present but vsa_evidence_bundle digest missing"
            )
        report_id = None
        if isinstance(vsa, Mapping):
            report_id = vsa.get("report_id") or vsa.get("id")
        source["vsa_evidence_bundle_id"] = report_id or source.get(
            "vsa_evidence_bundle_id"
        )
        if not source.get("vsa_evidence_bundle_id"):
            raise PacketValidationError(
                "VSA present requires vsa_evidence_bundle_id on packet.source"
            )
        source["vsa_evidence_bundle_hash"] = vsa_digest
    complete["source"] = source

    # Rebuild digests after source enrichment so the map is included in the hash.
    complete["artifact_digests"] = build_artifact_digests(complete)
    hashed = attach_hash(complete, "packet_hash")
    if not verify_hash(hashed, "packet_hash"):
        raise PacketValidationError("Internal packet hash attach failed verification")
    verify_artifact_digests(hashed)
    return freeze_packet(hashed)


def revise_packet_body(
    prior: Mapping[str, Any],
    *,
    review_artifacts_update: Mapping[str, Any] | None = None,
    source_update: Mapping[str, Any] | None = None,
    scientific_context_update: Mapping[str, Any] | None = None,
    review_mode: str | None = None,
) -> dict[str, Any]:
    """
    Build a mutable draft for a new content revision.

    Keeps ``packet_id`` and ``action_chain_id`` stable. Increments
    ``content_revision`` and records ``supersedes_packet_hash``.
    Changing ``review_mode`` requires a new revision (and re-review for grants).
    """
    require_frozen_packet(prior, context="revise_packet")
    body = thaw_packet(prior)
    prior_hash = body.get("packet_hash")
    if not isinstance(prior_hash, str) or not _SHA256_RE.match(prior_hash):
        raise PacketValidationError("Prior packet missing verifying packet_hash")

    draft = copy.deepcopy(body)
    draft.pop("packet_hash", None)
    draft["content_revision"] = int(body["content_revision"]) + 1
    draft["supersedes_packet_hash"] = prior_hash

    if review_artifacts_update:
        artifacts = dict(draft.get("review_artifacts") or {})
        artifacts.update(dict(review_artifacts_update))
        draft["review_artifacts"] = artifacts
    if source_update:
        source = dict(draft.get("source") or {})
        source.update(dict(source_update))
        draft["source"] = source
    if scientific_context_update:
        ctx = dict(draft.get("scientific_context") or {})
        ctx.update(dict(scientific_context_update))
        draft["scientific_context"] = ctx
    if review_mode is not None:
        from scope.review_mode import normalize_review_mode

        draft["review_mode"] = normalize_review_mode(review_mode)

    # created_at stays as original creation; revision time is not a substitute id.
    return draft


# Re-export SchemaValidationError for callers that treat finalize failures uniformly.
_ = SchemaValidationError
