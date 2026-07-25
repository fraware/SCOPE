"""Immutable grant finalization: assemble once, hash once, sign once, freeze."""

from __future__ import annotations

import copy
import warnings
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping

from scientific_authorization_contracts.errors import EnvelopeValidationError
from scientific_authorization_contracts.grant import (
    CanonicalGrantBytes,
    mark_untrusted_grant_dict,
    require_valid_source_block,
)

from scope.config import is_production_mode
from scope.errors import GrantValidationError
from scope.grant_profiles import validate_grant_against_profile
from scope.hash import attach_hash, canonical_json, verify_hash
from scope.signing import Signer, verify_artifact_signature

SIGNATURE_ALGORITHM = "Ed25519"

# Re-export contracts type marker for persistence/transport.
__all__ = [
    "CanonicalGrantBytes",
    "FinalizedGrant",
    "FrozenGrantDict",
    "GrantDraft",
    "assemble_all_fields",
    "deprecate_post_issue_sign_grant",
    "finalize_and_sign_grant",
    "freeze_grant",
    "parse_grant_dict",
    "thaw_grant",
    "to_canonical_grant_bytes",
    "validate_semantics",
    "verify_final_signature",
]


class FrozenGrantDict(dict):
    """Dict subclass that rejects mutation after ``freeze()``."""

    __slots__ = ("_frozen",)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        object.__setattr__(self, "_frozen", False)

    def freeze(self) -> FrozenGrantDict:
        object.__setattr__(self, "_frozen", True)
        return self

    @property
    def frozen(self) -> bool:
        return bool(getattr(self, "_frozen", False))

    def _reject(self) -> None:
        if getattr(self, "_frozen", False):
            raise TypeError("Finalized grant is immutable")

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


FinalizedGrant = FrozenGrantDict

REQUIRED_SOURCE_KEYS = (
    "packet_id",
    "packet_hash",
    "decision_id",
    "decision_hash",
    "akta_record_id",
    "akta_record_hash",
    "review_trigger_id",
    "review_trigger_hash",
)


@dataclass
class GrantDraft:
    """Complete unsigned grant body prior to hash and signature."""

    body: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return copy.deepcopy(self.body)


def _deep_freeze(value: Any) -> Any:
    if isinstance(value, dict):
        frozen = FrozenGrantDict({k: _deep_freeze(v) for k, v in value.items()})
        return frozen.freeze()
    if isinstance(value, list):
        return tuple(_deep_freeze(v) for v in value)
    if isinstance(value, tuple):
        return tuple(_deep_freeze(v) for v in value)
    return value


def freeze_grant(grant: Mapping[str, Any]) -> FinalizedGrant:
    """Return a deeply frozen grant mapping that rejects mutation."""
    return _deep_freeze(dict(grant))


def to_canonical_grant_bytes(grant: Mapping[str, Any]) -> CanonicalGrantBytes:
    """
    Serialize a grant to ``CanonicalGrantBytes``.

    Uses the same canonical JSON encoding as grant hashing/signing
    (``scope.hash.canonical_json`` / contracts hashing). These bytes are the
    signed persistence and transport artifact. Runtime markers such as
    ``_untrusted_parse`` are omitted.
    """
    body = thaw_grant(grant)
    body.pop("_untrusted_parse", None)
    return CanonicalGrantBytes(canonical_json(body).encode("utf-8"))


def parse_grant_dict(data: Mapping[str, Any]) -> dict[str, Any]:
    """
    Parse an external grant mapping into a mutable dict.

    The result is marked untrusted via ``mark_untrusted_grant_dict``. Callers
    MUST re-verify the issuer signature over ``CanonicalGrantBytes`` before
    treating the grant as authoritative. In-memory thaw of a freshly finalized
    grant for ledger persistence should use ``thaw_grant`` instead.
    """
    return mark_untrusted_grant_dict(thaw_grant(data))


def assemble_all_fields(draft: GrantDraft) -> dict[str, Any]:
    """
    Deep-copy the draft and assert required assembled fields are present.

    Assembly itself happens in GrantEngine / ScopeEngine; the finalizer owns
    the last structural check before hash/sign, including source-chain hashes.
    """
    complete = draft.to_dict()
    required_top = (
        "grant_id",
        "grant_version",
        "created_at",
        "source",
        "authorization",
        "constraints",
        "expiration",
        "provenance",
        "issuer",
    )
    missing = [k for k in required_top if k not in complete]
    if missing:
        raise GrantValidationError(
            f"Grant draft missing required assembled fields: {missing}"
        )
    auth = complete.get("authorization") or {}
    if not auth.get("authorization_envelope"):
        raise GrantValidationError(
            "Grant draft requires authorization.authorization_envelope"
        )
    source = complete.get("source") or {}
    for key in REQUIRED_SOURCE_KEYS:
        if not source.get(key):
            raise GrantValidationError(f"Grant draft source missing {key}")

    try:
        require_valid_source_block(
            source,
            require_action_chain_id=True,
            require_vsa_binding=bool(source.get("vsa_evidence_bundle_id")),
            require_artifact_digests=True,
        )
    except EnvelopeValidationError as exc:
        raise GrantValidationError(str(exc)) from exc
    if source.get("session_id") and not complete.get("session_resolution_artifact"):
        # Multi-review drafts must carry the session resolution artifact.
        if not (
            source.get("resolution_hash") or source.get("session_resolution_hash")
        ):
            raise GrantValidationError(
                "Session grant draft requires session_resolution_artifact "
                "or resolution_hash"
            )
    return complete


def validate_semantics(grant: dict[str, Any]) -> None:
    """Semantic checks independent of JSON Schema profile."""
    provenance = grant.get("provenance") or {}
    if not provenance.get("scope_policy_hash"):
        raise GrantValidationError("Grant provenance requires scope_policy_hash")
    if not provenance.get("signing_assurance_level"):
        raise GrantValidationError("Grant provenance requires signing_assurance_level")
    if not provenance.get("identity_assurance_level"):
        raise GrantValidationError("Grant provenance requires identity_assurance_level")
    issuer = grant.get("issuer") or {}
    if not issuer.get("issuer_identity"):
        raise GrantValidationError("Grant requires issuer.issuer_identity")
    auth = grant.get("authorization") or {}
    envelope = auth.get("authorization_envelope") or {}
    if "allowed_tools" not in envelope and "allowed_tools" not in auth:
        raise GrantValidationError("Grant authorization missing allowed_tools")


def _attach_issuer_identity(grant: dict[str, Any], issuer_signer: Signer) -> dict[str, Any]:
    result = dict(grant)
    issuer = dict(result.get("issuer") or {})
    issuer["issuer_identity"] = issuer.get("issuer_identity") or "scope-authorization-service"
    issuer["issuer_key_id"] = issuer_signer.public_key_ref()
    result["issuer"] = issuer
    return result


def _sign_final_hash(grant: dict[str, Any], issuer_signer: Signer) -> dict[str, Any]:
    result = dict(grant)
    if "grant_hash" not in result:
        raise GrantValidationError("grant_hash required before signing")
    result["signature_algorithm"] = SIGNATURE_ALGORITHM
    result["signed_payload_hash"] = result["grant_hash"]
    result["grant_signature"] = issuer_signer.sign(result, "grant_hash")
    return result


def verify_final_signature(grant: dict[str, Any], issuer_signer: Signer) -> None:
    if not verify_hash(grant, "grant_hash"):
        raise GrantValidationError("Final grant hash verification failed")
    if grant.get("signed_payload_hash") != grant.get("grant_hash"):
        raise GrantValidationError("signed_payload_hash must equal grant_hash")
    if not verify_artifact_signature(
        grant,
        issuer_signer,
        hash_field="grant_hash",
        signature_field="grant_signature",
    ):
        raise GrantValidationError("Final grant signature verification failed")


def finalize_and_sign_grant(
    draft: GrantDraft,
    issuer_signer: Signer | None = None,
    *,
    require_signature: bool | None = None,
) -> FinalizedGrant:
    """
    Single production finalization path: assemble → validate → hash → sign → freeze.

    Only this function attaches ``grant_hash`` / ``grant_signature`` for issuance.
    """
    if require_signature is None:
        require_signature = is_production_mode()

    complete = assemble_all_fields(draft)
    # Strip any accidental pre-hash / signature fields from draft assembly.
    for field_name in (
        "grant_hash",
        "grant_signature",
        "signed_payload_hash",
        "signature_algorithm",
        "reviewer_public_key_ref",
        "reviewer_public_key_path",
    ):
        complete.pop(field_name, None)

    validate_semantics(complete)

    if issuer_signer is None:
        if require_signature:
            raise GrantValidationError(
                "Production grant finalization requires an issuer signer"
            )
        hashed = attach_hash(complete, "grant_hash")
        validate_grant_against_profile(hashed, profile="development")
        return freeze_grant(hashed)

    complete = _attach_issuer_identity(complete, issuer_signer)
    validate_grant_against_profile(complete, profile="institutional", pre_signature=True)
    hashed = attach_hash(complete, "grant_hash")
    signed = _sign_final_hash(hashed, issuer_signer)
    verify_final_signature(signed, issuer_signer)
    validate_grant_against_profile(signed, profile="institutional")
    return freeze_grant(signed)


def thaw_grant(grant: Mapping[str, Any]) -> dict[str, Any]:
    """
    Deep-copy a (possibly frozen) grant into a plain mutable dict.

    Nested tuples (frozen lists) become lists. This does **not** mark the result
    untrusted; use ``parse_grant_dict`` for externally loaded artifacts that
    require CanonicalGrantBytes signature re-verification.
    """

    def _thaw(value: Any) -> Any:
        if isinstance(value, MappingProxyType) or isinstance(value, FrozenGrantDict):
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

    return _thaw(grant)


def deprecate_post_issue_sign_grant() -> None:
    warnings.warn(
        "sign_grant is deprecated as a production issuance path; "
        "use finalize_and_sign_grant / issue_grant(..., issuer_signer=...) instead. "
        "Retained for admin re-verify and legacy fixtures only.",
        DeprecationWarning,
        stacklevel=3,
    )
