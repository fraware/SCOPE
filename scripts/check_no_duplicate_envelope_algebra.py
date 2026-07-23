"""Reject a second envelope_contains / envelope_intersection implementation under scope/.

Allow import/re-export and thin wrappers that call into scientific_authorization_contracts.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCOPE_DIR = ROOT / "scope"
FORBIDDEN = frozenset({"envelope_contains", "envelope_intersection"})


def _is_reexport_or_wrapper(node: ast.AST) -> bool:
    """True if function body only delegates (return call / assign wrap) — not a real impl."""
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    body = [stmt for stmt in node.body if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Constant)]
    # docstring-only skip already handled; allow pass-through wrappers.
    if len(body) == 1 and isinstance(body[0], ast.Return) and isinstance(body[0].value, ast.Call):
        return True
    if len(body) <= 3:
        # Thin try/except translate wrappers are OK if they call a shared_* or imported symbol.
        src = ast.dump(node)
        if "scientific_authorization_contracts" in src or "_shared_" in src:
            return True
    return False


def main() -> int:
    violations: list[str] = []
    for path in sorted(SCOPE_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in FORBIDDEN:
                # Module-level defs of these names under scope/ are forbidden unless wrappers.
                if path.name == "authorization_envelope.py" and _is_reexport_or_wrapper(node):
                    continue
                # Assign-style re-exports: envelope_contains = _wrap(...) are Assign, not FunctionDef.
                violations.append(f"{path.relative_to(ROOT)}:{node.lineno}: def {node.name}")
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in FORBIDDEN:
                        # Re-export assignments are allowed (import/_wrap).
                        continue
    if violations:
        print("Duplicate envelope algebra implementations found under scope/:", file=sys.stderr)
        for item in violations:
            print(f"  {item}", file=sys.stderr)
        return 1
    print("OK: no duplicate envelope_contains/envelope_intersection implementations under scope/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
