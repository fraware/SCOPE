"""Build contracts+SCOPE wheels and verify a signed workflow in an empty venv.

Steps:
  1. Build wheel+sdist for contracts and SCOPE
  2. twine check
  3. Install into empty venv (contracts first, then SCOPE)
  4. Load schemas → signed decision → signed grant → verify → check+consume → PF/PCS export
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "scientific-authorization-contracts"


def _run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.check_call(cmd, cwd=str(cwd or ROOT), env=env)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="scope-clean-venv-") as tmp:
        tmp_path = Path(tmp)
        dist = tmp_path / "dist"
        dist.mkdir()
        venv_dir = tmp_path / "venv"
        venv.create(venv_dir, with_pip=True)
        if sys.platform == "win32":
            python = venv_dir / "Scripts" / "python.exe"
            pip = venv_dir / "Scripts" / "pip.exe"
        else:
            python = venv_dir / "bin" / "python"
            pip = venv_dir / "bin" / "pip"

        _run([str(pip), "install", "--upgrade", "pip", "setuptools", "wheel", "build", "twine"])
        _run([str(python), "-m", "build", "--outdir", str(dist), str(CONTRACTS)])
        _run([str(python), "-m", "build", "--outdir", str(dist), str(ROOT)])

        artifacts = [str(p) for p in sorted(dist.iterdir()) if p.is_file()]
        _run([str(python), "-m", "twine", "check", *artifacts])

        contracts_wheel = next(dist.glob("scientific_authorization_contracts-*.whl"))
        scope_wheel = next(dist.glob("scope_protocol-*.whl"))
        _run([str(pip), "install", str(contracts_wheel)])
        _run([str(pip), "install", "--find-links", str(dist), str(scope_wheel)])

        probe_path = tmp_path / "release_probe.py"
        probe_path.write_text(
            f"""\
from pathlib import Path
import tempfile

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

assert callable(envelope_contains) and callable(envelope_intersection)
prov = authorization_schema_provenance()
assert prov["contracts_package_version"]
assert str(prov["runtime_evaluator_registry_hash"]).startswith("sha256:")
load_schema("authorization_envelope.v2.schema.json")
load_grant_profile_schema("development")
load_grant_profile_schema("institutional")

root = Path({str(ROOT)!r})
policy = root / "policy"
ex = root / "examples" / "protocol_change_review"
tmp = Path(tempfile.mkdtemp(prefix="scope-release-"))
key, pub = tmp / "reviewer.pem", tmp / "reviewer.pub"
issuer_key, issuer_pub = tmp / "issuer.pem", tmp / "issuer.pub"
Ed25519Signer.generate_keypair(key, pub)
Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
ledger = SqliteScopeLedger(tmp / "ledger.sqlite", tenant_id="default")
engine = ScopeEngine.from_policy_dir(
    policy,
    ledger=ledger,
    require_manifest_signature=False,
    issuer_verifier=Ed25519Signer(issuer_key),
)
packet = engine.create_packet(ex / "akta_record.json", ex / "review_trigger.json")
envelope = envelope_for_scope("protocol_draft", engine.policy).to_dict()
decision = engine.submit_decision(
    packet,
    {{"reviewer_id": "r1", "role": "protocol_owner"}},
    {{
        "type": "approve_narrower_scope",
        "approved_scope": "protocol_draft",
        "approved_authorization_envelope": envelope,
        "rationale": "release acceptance",
    }},
)
decision = engine.sign_decision(decision, Ed25519Signer(key))
assert decision.get("decision_signature")
assert engine.verify_decision(decision, Ed25519Signer(key))
grant = engine.issue_grant(packet, decision, issuer_signer=Ed25519Signer(issuer_key))
assert grant.get("grant_signature")
assert engine.verify_grant(grant, Ed25519Signer(issuer_key))
action = {{
    "requested_tool": "protocol_editor.draft_change",
    "family": "protocol",
    "operation": "draft",
    "protocol_version": (packet.get("scientific_context") or {{}}).get("protocol_version"),
    "evidence_state": "recorded",
}}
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
        # Wheel provides scope/; adapters remain repo-local for export checks.
        env = os.environ.copy()
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            str(ROOT) if not existing else str(ROOT) + os.pathsep + existing
        )
        _run([str(python), str(probe_path)], env=env)
        assert contracts_wheel.exists() and scope_wheel.exists()
    print("OK: clean venv wheel import + signed release workflow passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
