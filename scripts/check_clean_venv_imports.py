"""Build contracts+SCOPE wheels and verify a signed workflow in an empty venv.

Clean-wheel rules (SCOPE 2.2 / P0-12):
  - No repository root on PYTHONPATH
  - Probe CWD is a temp directory containing only the venv, wheels, and temp data
  - Assert site-packages origins for scope, contracts, and adapters
  - Policy + example fixtures are copied into the temp dir (not reached via PYTHONPATH)
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "scientific-authorization-contracts"


def _isolated_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """Env for build/install/probe: never inherit repo PYTHONPATH leak."""
    env = dict(base or os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    # Keep user-site from shadowing the clean venv with editable installs.
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _run(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.check_call(cmd, cwd=str(cwd), env=_isolated_env(env))


def _copy_probe_fixtures(dest: Path) -> None:
    """Copy minimal policy + example fixtures into the temp workspace."""
    policy_src = ROOT / "policy"
    ex_src = ROOT / "examples" / "protocol_change_review"
    shutil.copytree(policy_src, dest / "policy")
    shutil.copytree(ex_src, dest / "examples" / "protocol_change_review")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="scope-clean-venv-") as tmp:
        tmp_path = Path(tmp)
        dist = tmp_path / "dist"
        dist.mkdir()
        work = tmp_path / "work"
        work.mkdir()
        _copy_probe_fixtures(work)

        venv_dir = tmp_path / "venv"
        venv.create(venv_dir, with_pip=True)
        if sys.platform == "win32":
            python = venv_dir / "Scripts" / "python.exe"
        else:
            python = venv_dir / "bin" / "python"

        # Build tooling runs from the temp dir; source trees are absolute paths.
        # Use `python -m pip` so pip can self-upgrade on Windows.
        _run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--upgrade",
                "pip",
                "setuptools",
                "wheel",
                "build",
                "twine",
            ],
            cwd=tmp_path,
        )
        _run([str(python), "-m", "build", "--outdir", str(dist), str(CONTRACTS)], cwd=tmp_path)
        _run([str(python), "-m", "build", "--outdir", str(dist), str(ROOT)], cwd=tmp_path)

        artifacts = [str(p) for p in sorted(dist.iterdir()) if p.is_file()]
        _run([str(python), "-m", "twine", "check", *artifacts], cwd=tmp_path)

        contracts_wheel = next(dist.glob("scientific_authorization_contracts-*.whl"))
        scope_wheel = next(dist.glob("scope_protocol-*.whl"))
        _run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--force-reinstall",
                "--no-deps",
                str(contracts_wheel),
            ],
            cwd=tmp_path,
        )
        _run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--force-reinstall",
                "--find-links",
                str(dist),
                str(scope_wheel),
            ],
            cwd=tmp_path,
        )

        probe_path = work / "release_probe.py"
        probe_path.write_text(
            """\
from pathlib import Path
import tempfile

import adapters
import scientific_authorization_contracts
import scope
import yaml
from scope import ScopeEngine
from scientific_authorization_contracts import (
    AuthorizationEnvelope,
    authorization_schema_provenance,
    envelope_contains,
    envelope_intersection,
    load_grant_profile_schema,
    load_schema,
)
from scope.scopes import envelope_for_scope
from scope.signing import Ed25519Signer
from scope.sqlite_ledger import SqliteScopeLedger
from adapters.pf_core.export_obligation import export_pf_obligation
from adapters.pcs.export_artifact import export_pcs_artifact

for mod in (scope, scientific_authorization_contracts, adapters):
    path = str(getattr(mod, "__file__", "") or "")
    assert "site-packages" in path.replace("\\\\", "/"), (
        f"{mod.__name__} must load from site-packages, got {path!r}"
    )

assert callable(envelope_contains) and callable(envelope_intersection)
prov = authorization_schema_provenance()
assert prov["contracts_package_version"]
assert str(prov["runtime_evaluator_registry_hash"]).startswith("sha256:")
load_schema("authorization_envelope.v2.schema.json")
load_grant_profile_schema("development")
load_grant_profile_schema("institutional")

root = Path.cwd()
policy = root / "policy"
ex = root / "examples" / "protocol_change_review"
assert policy.is_dir() and ex.is_dir(), "probe fixtures missing from CWD"
tmp = Path(tempfile.mkdtemp(prefix="scope-release-", dir=str(root)))
key, pub = tmp / "reviewer.pem", tmp / "reviewer.pub"
issuer_key, issuer_pub = tmp / "issuer.pem", tmp / "issuer.pub"
Ed25519Signer.generate_keypair(key, pub)
Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
reviewer = Ed25519Signer(key)
registry = {
    "version": "release-probe-v1",
    "reviewers": {
        "r1": {
            "public_key_ref": reviewer.public_key_ref(),
            "public_key_file": str(pub),
            "status": "active",
            "identity_assurance_floor": "IAL3",
            "tenant_id": "lab-a",
        }
    },
}
(policy / "reviewer_key_registry.yaml").write_text(
    yaml.safe_dump(registry), encoding="utf-8"
)
org_rbac = {
    "version": "scope-core-v1.0",
    "org_units": {
        "genomics_lab": {
            "tenant_id": "lab-a",
            "members": {"r1": {"roles": ["protocol_owner"]}},
        }
    },
    "delegations": [],
    "role_permissions": {
        "protocol_owner": {
            "can_submit_decisions": True,
            "can_vote_in_session": True,
        }
    },
}
(policy / "org_rbac.yaml").write_text(yaml.safe_dump(org_rbac), encoding="utf-8")
ledger = SqliteScopeLedger(tmp / "ledger.sqlite", tenant_id="lab-a")
engine = ScopeEngine.from_policy_dir(
    policy,
    tenant_id="lab-a",
    ledger=ledger,
    require_manifest_signature=False,
    issuer_verifier=Ed25519Signer(issuer_key),
)
# SCOPE-AS institutional path: mode 5 + independence + grant bindings.
# Must not silently fall back to pre-AS unsigned/unowned grant shape.
packet = engine.create_packet(
    ex / "akta_record.json",
    ex / "review_trigger.json",
    review_mode="bounded_execution_grant",
)
assert packet.get("review_mode") == "bounded_execution_grant"
assert packet.get("action_chain_id")
assert packet.get("packet_hash")
envelope = envelope_for_scope(
    "protocol_draft",
    engine.policy,
    environment={
        "tenant_id": "lab-a",
        "project_id": "demo_project",
        "institution_id": "demo-institution",
        "domain_overlay": "materials_v0.1",
    },
    expiration={
        "absolute_expiration": "2099-01-01T00:00:00Z",
        "expires_after": ["policy_version_change", "protocol_version_change"],
    },
).to_dict()
card = dict(envelope.get("cardinality") or {})
if card.get("mode") in (None, "unbounded"):
    envelope["cardinality"] = {
        "mode": "single",
        "maximum_uses": 1,
        "maximum_items": 1,
    }
independence = {
    "independence_schema_version": "scope-reviewer-independence-v1",
    "role": "protocol_owner",
    "conflict_declaration": {
        "declared": False,
        "statement": "No conflict declared for clean-venv release probe.",
        "declared_at": "2026-07-24T20:00:00Z",
    },
    "relationship_to_evidence_producer": "none",
    "relationship_to_action_owner": "unknown",
    "required_expertise": [],
    "actual_scope_of_review": (
        "Packet artifacts and requested authorization envelope."
    ),
    "saw_model_recommendations": False,
    "blinding_condition": "not_applicable",
}
decision = engine.submit_decision(
    packet,
    {
        "reviewer_id": "r1",
        "role": "protocol_owner",
        "conflict_declared": False,
        "independence": independence,
    },
    {
        "type": "approve_narrower_scope",
        "approved_scope": "protocol_draft",
        "approved_authorization_envelope": envelope,
        "rationale": "release acceptance",
    },
)
decision = engine.sign_decision(decision, Ed25519Signer(key))
assert decision.get("decision_signature")
assert (decision.get("reviewer") or {}).get("independence")
assert engine.verify_decision(decision, Ed25519Signer(key))
grant = engine.issue_grant(packet, decision, issuer_signer=Ed25519Signer(issuer_key))
assert grant.get("grant_signature")
assert engine.verify_grant(grant, Ed25519Signer(issuer_key))
source = grant.get("source") or {}
assert source.get("action_chain_id") == packet.get("action_chain_id")
assert source.get("artifact_digests") or source.get("packet_hash")
env = (grant.get("authorization") or {}).get("authorization_envelope") or {}
prov = grant.get("provenance") or {}
grant_env = dict(env.get("environment") or {})
assert grant_env.get("tenant_id") == "lab-a"
assert grant_env.get("project_id") == "demo_project"
assert grant_env.get("institution_id") == "demo-institution"
assert (env.get("expiration") or {}).get("absolute_expiration")
action = {
    "requested_tool": (env.get("allowed_tools") or ["protocol_editor.draft_change"])[0],
    "family": env.get("family") or "protocol",
    "operation": env.get("operation") or "draft",
    "target": dict(env.get("target") or {}),
    "environment": grant_env,
    "responsibility_level": env.get("responsibility_ceiling"),
    "protocol_version": (packet.get("scientific_context") or {}).get("protocol_version"),
    "evidence_state": (packet.get("scientific_context") or {}).get("evidence_state"),
    "validation_status": (packet.get("scientific_context") or {}).get("validation_status"),
    "tool_registry_hash": (grant.get("constraints") or {}).get("tool_registry_version"),
    "policy_manifest_hash": prov.get("authorization_manifest_hash")
    or prov.get("verified_policy_manifest_hash"),
    "item_count": 1,
}
pre = engine.preflight_authorize(grant["grant_id"], action)
assert pre.allowed, pre
consumed = engine.authorize_and_consume(grant["grant_id"], action, "release-1")
assert consumed.allowed, consumed
assert export_pf_obligation(grant)
pcs_dir = tmp / "pcs"
pcs_dir.mkdir()
export_pcs_artifact(
    packet, decision, grant, pcs_dir,
    ledger_events=engine.ledger.events(),
    quality_warnings=[],
)
print("clean-venv-release-ok", ScopeEngine, AuthorizationEnvelope)
""",
            encoding="utf-8",
        )

        # Explicitly scrub PYTHONPATH so the repo cannot shadow the wheels.
        _run([str(python), str(probe_path)], cwd=work)
        assert contracts_wheel.exists() and scope_wheel.exists()
    print("OK: clean venv wheel import + signed release workflow passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
