"""Operation partial orders from shared vocabulary (no lexical sort)."""

from __future__ import annotations

from scientific_authorization_contracts.errors import EnvelopeValidationError
from scientific_authorization_contracts.loaders import family_operations


def operation_rank(family: str, operation: str) -> int:
    ops = family_operations().get(family)
    if not ops or operation not in ops:
        raise EnvelopeValidationError(
            f"Unknown operation '{operation}' for family '{family}'"
        )
    return ops.index(operation)


def operation_is_narrower_or_equal(family: str, inner: str, outer: str) -> bool:
    return operation_rank(family, inner) <= operation_rank(family, outer)


def narrower_operation(family: str, left: str, right: str) -> str:
    return left if operation_rank(family, left) <= operation_rank(family, right) else right
