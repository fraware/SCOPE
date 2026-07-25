# Pre-existing failures (SCOPE-AS-00)

## Repairs performed in AS-00

**None.** AS-00 is documentation / ADR / baseline evidence only. No production behavior change and no test-fixture repairs were applied.

Rationale: the plan permits repairs only when they block later work **and** are in scope for this PR. Fixing ruff/mypy debt and 2.2 context fixture skew is substantive engineering that belongs in a dedicated hygiene PR (or early AS-01 prep), not in the institutional ADR baseline.

## Blockers recorded for SCOPE-AS-01

These exist at baseline rev `8e0c9da1f96447660f7bec75bb2489ba3910882f` and will block a clean AS-01 CI stack until addressed:

| Blocker | Impact on AS-01 |
|---------|-----------------|
| `ruff check` red (~43 findings) | `scripts/ci.ps1` / GitHub `test` job fails before schema work can be validated |
| `mypy scope` red (15 errors) | Same local CI gate failure |
| Pytest failures (context `project_id` / `protocol_version`, tenant binding, envelope vocabulary) | Cannot claim green regression suite when adding `action_chain_id` / packet freeze |
| Extended evals 9/23 | Same fixture/context gap; acceptance scenarios need bound review context |

Recommended before or at the start of AS-01: a small hygiene PR that (1) clears ruff autofixes + remaining lint, (2) reconciles mypy with contracts envelope types, (3) adds `project_id` / `protocol_version` (and tenant) to grant-path fixtures/evals so 2.2 fail-closed invariants are satisfied without weakening production checks.
