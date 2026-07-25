# SCOPE-AS-01 repairs (separate from feature work)

Repairs applied only when they blocked AS-01 validation. Pre-existing AS-00 CI debt (ruff/mypy/eval fixture skew) was **not** cleared in this change set.

## Applied

| Item | Why required for AS-01 |
|------|-------------------------|
| Editable reinstall of `scientific-authorization-contracts` from repo path | Local env was on site-packages 2.2.0 wheel without `require_action_chain_id` / VSA kwargs; AS-01 source validators live in the in-repo contracts tree |
| `tests/test_packets.py` and `tests/test_integration.py` list→sequence asserts for `required_review_roles` | Freeze profile deep-freezes lists to tuples (same pattern as grants); assertions updated to `list(...)` |

## Not repaired (still tracked from AS-00)

- `ruff check` / `mypy scope` baseline failures
- Pytest failures around `project_id` / `protocol_version` / tenant binding / envelope vocabulary outside AS-01 paths
- Extended evals 9/23

Those remain hygiene work and must not be silently weakened to green-wash AS-01.
