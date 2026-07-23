#!/usr/bin/env python3
"""Write the SCOPE 2.1 protocol-modification acceptance artifact pack.

Usage:
  python scripts/write_protocol_modification_acceptance_pack.py --out dist/acceptance_pack
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_p0_protocol_modification_acceptance import (  # noqa: E402
    _full_action,
    _issue_signed_grant,
    write_acceptance_artifact_pack,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run protocol-modification acceptance issuance and write artifact pack."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "dist" / "protocol_modification_acceptance_pack",
        help="Output directory for the artifact pack",
    )
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="scope-acceptance-") as tmp:
        tmp_path = Path(tmp)
        engine, packet, decision, grant, _issuer = _issue_signed_grant(tmp_path)
        action = _full_action(grant, packet)
        result = engine.authorize_and_consume(grant["grant_id"], action, "acceptance-pack-use")
        if not result.allowed:
            print(f"authorize_and_consume failed: {result.code} {result.reason}", file=sys.stderr)
            return 1
        out = write_acceptance_artifact_pack(
            args.out,
            packet=packet,
            decision=decision,
            grant=grant,
            engine=engine,
        )
        print(f"Wrote acceptance artifact pack to {out}")
        print(f"grant_id={grant['grant_id']} grant_hash={grant.get('grant_hash')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
