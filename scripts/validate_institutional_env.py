#!/usr/bin/env python3
"""Print institutional env checklist / production_rest_ready status.

Does not contact a live IdP. Safe for operators validating wiring.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scope.institutional_env import (  # noqa: E402
    assert_live_contract_paths_or_raise,
    github_org_vars_checklist,
    missing_sibling_paths,
    production_env_checklist,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON",
    )
    parser.add_argument(
        "--require-live-contracts",
        action="store_true",
        help="Exit non-zero if SCOPE_REQUIRE_LIVE_CONTRACTS and sibling paths missing",
    )
    parser.add_argument(
        "--require-production-ready",
        action="store_true",
        help="Exit non-zero unless production_rest_ready() passes",
    )
    args = parser.parse_args()

    report = production_env_checklist()
    report["github_org_vars"] = github_org_vars_checklist()
    report["missing_sibling_paths"] = missing_sibling_paths()

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print("production_rest_ready:", report["production_rest_ready"])
        if report["missing_requirements"]:
            print("missing_requirements:", ", ".join(report["missing_requirements"]))
        print("sibling_paths:", report["sibling_paths"])
        print("missing_sibling_paths:", report["missing_sibling_paths"] or "(none)")
        print("sibling_clone_urls_configured:", report["sibling_clone_urls_configured"])
        print("\nGitHub org/repo variables:")
        for row in report["github_org_vars"]:
            also = f" (alias {row['also']})" if row.get("also") else ""
            print(f"  - {row['name']}{also}: {row['purpose']}")

    if args.require_live_contracts:
        try:
            assert_live_contract_paths_or_raise()
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 1

    if args.require_production_ready and not report["production_rest_ready"]:
        print(
            "production_rest_ready=false; missing: "
            + ", ".join(report["missing_requirements"]),
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
