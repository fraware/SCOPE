#!/usr/bin/env python3
"""Fail CI when authorization envelope schema drift is detected.

Compares the shared scientific-authorization-contracts envelope schema hash
against the hash recorded by SCOPE's contract loader. When AKTA_REPO_PATH is
set, also compares against AKTA's copy of the same schema artifact.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scope.contract_loader import (  # noqa: E402
    ENVELOPE_SCHEMA_NAME,
    authorization_envelope_schema_hash,
    contracts_root,
    schema_bytes_hash,
)


def main() -> int:
    local = authorization_envelope_schema_hash()
    schema_path = contracts_root() / "schemas" / ENVELOPE_SCHEMA_NAME
    if not schema_path.is_file():
        print(f"Missing shared schema: {schema_path}", file=sys.stderr)
        return 1
    recomputed = schema_bytes_hash(schema_path)
    if local != recomputed:
        print(
            f"SCOPE contract loader hash drift: {local} != {recomputed}",
            file=sys.stderr,
        )
        return 1
    print(f"SCOPE authorization envelope schema hash: {local}")

    akta = os.environ.get("AKTA_REPO_PATH")
    if akta:
        candidates = [
            Path(akta)
            / "scientific-authorization-contracts"
            / "schemas"
            / ENVELOPE_SCHEMA_NAME,
            Path(akta) / "schemas" / ENVELOPE_SCHEMA_NAME,
            Path(akta) / "contracts" / "authorization_envelope.v2.schema.json",
        ]
        found = next((p for p in candidates if p.is_file()), None)
        if found is None:
            print(
                "AKTA_REPO_PATH set but authorization envelope schema not found; "
                "expected shared scientific-authorization-contracts copy",
                file=sys.stderr,
            )
            return 1
        akta_hash = schema_bytes_hash(found)
        if akta_hash != local:
            print(
                f"Schema drift SCOPE/AKTA: SCOPE={local} AKTA={akta_hash} ({found})",
                file=sys.stderr,
            )
            return 1
        print(f"AKTA schema hash matches: {akta_hash}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
