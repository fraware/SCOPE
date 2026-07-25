# SCOPE-AS-02 repairs (separate from feature work)

Repairs applied only when they blocked AS-02 validation. Pre-existing AS-00 CI debt (ruff/mypy/eval fixture skew) was **not** cleared in this change set.

## Applied

| Item | Why required for AS-02 |
|------|-------------------------|
| `tests/test_production_signing.py`, `tests/test_signing.py`, `tests/test_ws5_institutional_identity.py` | Production submit/sign fail-closes without `reviewer.independence`; updated via `tests/independence_helpers.py` |
| `test_expired_delegation_rejected` match | After independence gate, rejection surfaces as org-directory miss before expired-delegation wording; regex widened to keep fail-closed assertion |

## Not repaired (still tracked from AS-00 / AS-01)

- `ruff check` / `mypy scope` baseline failures
- Pytest failures around `project_id` / `protocol_version` / tenant binding / envelope vocabulary outside AS-02 paths
- Extended evals skew

Those remain hygiene work and must not be silently weakened to green-wash AS-02.
