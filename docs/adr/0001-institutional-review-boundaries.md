# ADR-0001: Institutional review boundaries

- Status: Accepted
- Date: 2026-07-24
- Deciders: SCOPE maintainers
- Baseline: SCOPE-AS-00 (`docs/baselines/SCOPE-AS-00/`)
- Related: [threat_model.md](../threat_model.md), [limitations.md](../limitations.md), [pilot_sequence.md](../pilot_sequence.md)

## Context

SCOPE records human review authority and bound grant use for AI-shaped scientific work. Operators and downstream systems (AKTA, PF-Core, PCS, Scientific Memory) must not treat SCOPE artifacts as scientific certification, RL training signal, or a substitute for upstream admissibility. Pilot deployments also need a stable taxonomy of review modes before runtime enforcement lands (SCOPE-AS-03).

## Decision

### Mission

SCOPE is the institutional **human-review and bounded-authorization** layer:

- Build review packets from upstream signals and evidence digests.
- Capture typed reviewer decisions with provenance.
- Issue grants whose authority is no broader than the approved envelope.
- Enforce grants at runtime (preflight / atomic consume) and record ledger evidence.
- Export obligations and packaging refs for PF-Core and PCS when configured.

### Immutability of decisions

Once a decision (and, after later freeze work, a packet/grant) is finalized and signed for an authorizing path, its signed payload bytes are immutable. Outcomes, reflections, quality aggregates, and ledger events may **append** new artifacts that reference prior hashes; they must not mutate signed decision or grant bytes. Unknown or missing chain refs fail closed (reject / indeterminate), never silent acceptance.

### Pilot mode taxonomy (five modes)

These are the institutional pilot modes. Runtime enforcement is specified in
[ADR-0005](0005-pilot-review-mode-enforcement.md). Names are stable; do not invent
aliases in production contracts.

| Mode ID | Name | Intent |
|---------|------|--------|
| 1 | `retrospective_simulated` | Replay or simulate review on historical or synthetic actions; no authorizing grant issuance. |
| 2 | `prospective_blinded_shadow` | Live or prospective shadow review with blinding constraints; decisions are non-authorizing; no grant issuance. |
| 3 | `read_only_operational` | Operational observation and read-only tooling; no execution-authorizing grants. |
| 4 | `execution_adjacent_approval` | Approvals allowed only for non-execution / draft-adjacent families under a responsibility ceiling; not full execution grants. |
| 5 | `bounded_execution_grant` | Full institutional grant path for narrowly bounded execution under production controls. |

Mapping to existing stage narrative in `docs/pilot_sequence.md` (deployment guidance, not a second enum):

- Shadow ≈ modes 1–2
- Draft-only ≈ modes 3–4 with non-mutating envelopes
- Bounded validation ≈ mode 5

Fail-closed default for unset mode in production (`SCOPE_PRODUCTION_MODE`): treat as `read_only_operational`, not silent grant enablement (SCOPE-AS-03 / ADR-0005).

### Relationship to AKTA / PF / PCS

| System | Boundary |
|--------|----------|
| **AKTA** | Upstream admissibility and review triggers. SCOPE does not replace AKTA decisions or certify that an action is scientifically admissible. SCOPE consumes AKTA record/trigger refs (and hashes) as source bindings. |
| **PF-Core** | Downstream runtime obligation verification. SCOPE exports obligations; PF verifies compliance. SCOPE is not the obligation checker of record. |
| **PCS** | Downstream release packaging. SCOPE exports packet/decision/grant packaging artifacts; PCS does not grant runtime authority. |
| **VSA** | Optional scientific report enrichment inside packet `review_artifacts`. Presence of a VSA report does not make SCOPE a scientific-truth oracle. |
| **Scientific Memory** | Optional grantable tool/family slot and future outcome id refs only. SCOPE does not host or certify scientific memory contents. |
| **OVK** | Out of SCOPE’s trusted kernel for this baseline; checker dispatch remains external unless a later ADR adds a thin invocation adapter. |

## Consequences

- All institutional hardening PRs inherit these non-claims and mode names.
- Threat model and limitations docs point here for claim boundaries.
- Packet freeze is specified in [ADR-0003](0003-packet-content-revision-and-freeze.md); independence evidence in [ADR-0004](0004-reviewer-independence-evidence.md); mode enforcement in [ADR-0005](0005-pilot-review-mode-enforcement.md); append-only outcomes/reflections in [ADR-0008](0008-outcome-feedback-append-only.md).

## Non-claims (normative)

SCOPE records human review authority and grant use. SCOPE does **not**:

1. Certify scientific correctness, safety, legality, or institutional ethics approval.
2. Replace AKTA admissibility, IRB/biosafety/EHS/legal compliance, or domain safety review.
3. Serve as an RL environment, preference dataset, or automated policy that substitutes for a qualified reviewer.
4. Mutate signed decisions or grants after outcomes, reflections, or quality metrics are recorded.
5. Guarantee reviewer competence, honesty, independence from institutional pressure, or absence of collusion (independence evidence ≠ proof of honesty; see [ADR-0004](0004-reviewer-independence-evidence.md) / threat model).
6. Provide production-certified WORM retention, live IdP, or live remote ledger without operator-managed infrastructure (see `docs/limitations.md` and `docs/definition_of_done.md`).
