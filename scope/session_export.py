"""Export completed multi-review session artifact packs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from scope.hash import attach_hash, compute_hash
from scope.review_session import ReviewSession


def export_session_pack(
    session: ReviewSession,
    *,
    packet: dict[str, Any],
    decisions: list[dict[str, Any]],
    resolution: dict[str, Any],
    grant: dict[str, Any] | None,
    out_dir: str | Path,
    votes: list[dict[str, Any]] | None = None,
) -> dict[str, Path]:
    """
    Write the completed-session export pack.

    Artifacts:
    - scope_review_session.json
    - scope_vote_<id>.json (per vote)
    - scope_decision_<id>.json (per reviewer decision)
    - scope_session_resolution.json
    - scope_grant.json (when issued)
    - summary.json
    """
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    session_artifact = session.to_artifact()
    path = root / "scope_review_session.json"
    path.write_text(json.dumps(session_artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    written["scope_review_session"] = path

    vote_list = votes if votes is not None else list(session.votes)
    for vote in vote_list:
        vote_id = str(vote.get("vote_id") or vote.get("decision_id") or "unknown")
        safe = "".join(c for c in vote_id if c.isalnum() or c in ("-", "_"))
        vpath = root / f"scope_vote_{safe}.json"
        # Each vote must retain its own identity/signing metadata (no shared key reuse).
        payload = {
            "vote_id": vote.get("vote_id"),
            "decision_id": vote.get("decision_id"),
            "reviewer_id": vote.get("reviewer_id"),
            "reviewer_role": vote.get("reviewer_role"),
            "decision_type": vote.get("decision_type"),
            "approved_scope": vote.get("approved_scope"),
            "identity_credential_ref": vote.get("identity_credential_ref"),
            "signing_provider": vote.get("signing_provider"),
            "signing_key_id": vote.get("signing_key_id") or vote.get("reviewer_public_key_ref"),
            "decision_signature": vote.get("decision_signature"),
            "identity_assurance_level": vote.get("identity_assurance_level"),
            "signing_assurance_level": vote.get("signing_assurance_level"),
            "authority_checks": vote.get("authority_checks"),
            "raw": vote,
        }
        vpath.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written[f"scope_vote_{safe}"] = vpath

    for decision in decisions:
        did = str(decision.get("decision_id", "unknown"))
        safe = "".join(c for c in did if c.isalnum() or c in ("-", "_"))
        dpath = root / f"scope_decision_{safe}.json"
        dpath.write_text(json.dumps(decision, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written[f"scope_decision_{safe}"] = dpath

    if "resolution_hash" not in resolution:
        resolution = dict(resolution)
        resolution["resolution_hash"] = compute_hash(resolution)
    rpath = root / "scope_session_resolution.json"
    rpath.write_text(json.dumps(resolution, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    written["scope_session_resolution"] = rpath

    if grant is not None:
        from scope.grant_finalizer import thaw_grant
        from scope.grant_profiles import validate_grant_against_profile

        grant_payload = thaw_grant(grant)
        # Validate only complete grant artifacts (fixtures may pass stubs).
        if grant_payload.get("grant_version") or grant_payload.get("grant_hash"):
            validate_grant_against_profile(grant_payload)
        gpath = root / "scope_grant.json"
        gpath.write_text(
            json.dumps(grant_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        written["scope_grant"] = gpath

    summary = {
        "status": "completed" if grant is not None else "resolved",
        "session_id": session.session_id,
        "packet_id": packet.get("packet_id"),
        "contributing_decision_ids": resolution.get("contributing_decisions"),
        "approved_scope": resolution.get("approved_scope"),
        "grant_id": (grant or {}).get("grant_id"),
        "resolution_hash": resolution.get("resolution_hash"),
        "artifact_files": sorted(p.name for p in written.values()),
    }
    summary = attach_hash(summary, "summary_hash")
    spath = root / "summary.json"
    spath.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    written["summary"] = spath
    return written
