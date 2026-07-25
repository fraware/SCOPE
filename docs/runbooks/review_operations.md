# Runbook: Review operations

## Purpose

Operate the institutional review chain for mode `bounded_execution_grant`
(mode 5) and adjacent pilot modes without reopening shadow authorization.

## Canonical chain

```text
Proposed action / AKTA
  -> Frozen packet (content_revision + packet_hash)
  -> Independence-bearing decision (signed)
  -> Bound institutional grant (mode 5 only for execution grants)
  -> Runtime preflight + atomic consume
  -> PF obligation + PCS release_manifest
  -> Append-only outcome_link (+ optional reviewer_reflection)
```

## Mode rules (fail closed)

| Mode | Grant issue |
|------|-------------|
| `retrospective_simulated` | Blocked |
| `prospective_blinded_shadow` | Blocked (requires blinded decisions) |
| `read_only_operational` | Blocked |
| `execution_adjacent_approval` | Non-execution families only (policy) |
| `bounded_execution_grant` | Full institutional grant path |

Unset production mode defaults to `read_only_operational` — not silent grant
enablement. See [ADR-0005](../adr/0005-pilot-review-mode-enforcement.md).

## Operator checklist

1. Create / revise packet via engine (`create_packet` / `revise_packet`); never
   mutate a frozen packet in place.
2. Ensure independence block present before production signing.
3. Issue grant only in allowed modes; verify `source.action_chain_id` and
   artifact digests bind the frozen packet.
4. Require preflight when `policy/runtime_evidence_policy.yaml` says so; then
   consume with an idempotency key.
5. Export PF/PCS with chain refs; fail closed if refs claimed but missing.
6. Append outcome links; never patch decision/grant bytes after the fact.

## Reconstruction

```bash
python scripts/reconstruct_pilot_chain.py \
  --pilot-dir examples/institutional_pilot_as \
  --institutional-stack
```

Regenerate fixture artifacts (updates checksums):

```bash
python scripts/build_institutional_pilot_as_fixture.py
```

## Related docs

- [pilot_sequence.md](../pilot_sequence.md)
- [reviewer_guide.md](../reviewer_guide.md)
- [quality_metrics.md](../quality_metrics.md) (process metrics only; no scientific truth claims)
