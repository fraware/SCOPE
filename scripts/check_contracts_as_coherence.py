#!/usr/bin/env python3
"""Fail closed when scientific-authorization-contracts lacks AS APIs.

Institutional hardening (SCOPE-AS-01..AS-04) requires the in-repo contracts
tree (or a rebuilt wheel that includes those validators). A stale site-packages
2.2.0 wheel without ``require_action_chain_id`` / ``institution_id`` /
``outcome_hash`` produces silent wrong-behavior and cascading test failures.

Usage:
  python scripts/check_contracts_as_coherence.py
"""

from __future__ import annotations

import inspect
import sys
from pathlib import Path


def main() -> int:
    try:
        import scientific_authorization_contracts as contracts
        from scientific_authorization_contracts.environments import (
            KNOWN_ENVIRONMENT_FIELDS,
        )
        from scientific_authorization_contracts.grant import require_valid_source_block
        from scientific_authorization_contracts.hashing import HASH_FIELDS
    except ImportError as exc:
        print(f"FAIL: contracts import error: {exc}", file=sys.stderr)
        return 1

    origin = Path(getattr(contracts, "__file__", "") or "")
    print(f"contracts origin: {origin}")

    sig = inspect.signature(require_valid_source_block)
    required_kwargs = {
        "require_action_chain_id",
        "require_vsa_binding",
        "require_artifact_digests",
    }
    missing = sorted(required_kwargs - set(sig.parameters))
    if missing:
        print(
            "FAIL: require_valid_source_block missing AS kwargs: "
            f"{missing}. Reinstall editable contracts from the monorepo:\n"
            '  python -m pip install -e "./scientific-authorization-contracts"',
            file=sys.stderr,
        )
        return 1

    if "institution_id" not in KNOWN_ENVIRONMENT_FIELDS:
        print(
            "FAIL: KNOWN_ENVIRONMENT_FIELDS missing institution_id "
            "(stale contracts wheel).",
            file=sys.stderr,
        )
        return 1

    for field in ("outcome_hash", "reflection_hash"):
        if field not in HASH_FIELDS:
            print(
                f"FAIL: HASH_FIELDS missing {field} (stale contracts wheel).",
                file=sys.stderr,
            )
            return 1

    repo_marker = Path(__file__).resolve().parents[1] / "scientific-authorization-contracts"
    origin_s = str(origin).replace("\\", "/")
    if "site-packages" in origin_s and repo_marker.is_dir():
        # Editable/monorepo install preferred for development; rebuilt wheels OK
        # only when APIs above are present (already checked).
        print(
            "NOTE: contracts loaded from site-packages with AS APIs present "
            "(acceptable if wheel was rebuilt from this tree)."
        )
    elif "scientific-authorization-contracts" in origin_s:
        print("OK: contracts loaded from monorepo editable path")
    else:
        print("OK: contracts AS APIs present")

    print("contracts AS coherence PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
