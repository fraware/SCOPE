"""SCOPE 2.2 mandatory 14-step SCOPE↔AKTA wheel interoperability runner.

Fail-closed: missing AKTA wheel / documented strict-verify entrypoints is a
non-zero exit. Repository presence alone is never a pass.

Documented AKTA entrypoints (resolved via importlib; never invented):
  - akta.scope_interop.strict_verify_grant
  - akta.scope_interop.verify_action_containment
  - akta.scope_interop.verify_status_attestation
  - akta.scope_interop.verify_evidence_independence
  - akta.scope_interop.reject_exhausted_use
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]

AKTA_ENTRYPOINTS = (
    ("akta.scope_interop", "strict_verify_grant"),
    ("akta.scope_interop", "verify_action_containment"),
    ("akta.scope_interop", "verify_status_attestation"),
    ("akta.scope_interop", "verify_evidence_independence"),
    ("akta.scope_interop", "reject_exhausted_use"),
)


def _fail(message: str, code: int = 2) -> int:
    print(f"FAIL: {message}", file=sys.stderr)
    return code


def _resolve_entrypoint(module_name: str, attr: str) -> Callable[..., Any] | None:
    try:
        mod = importlib.import_module(module_name)
    except ImportError:
        return None
    fn = getattr(mod, attr, None)
    return fn if callable(fn) else None


def _akta_configured() -> bool:
    if importlib.util.find_spec("akta") is not None:
        return True
    if os.environ.get("AKTA_REPO_PATH") or os.environ.get("AKTA_WHEEL_PATH"):
        return True
    return False


def _require_akta_entrypoints() -> dict[str, Callable[..., Any]] | str:
    """Return entrypoint map or an error string."""
    wheel = os.environ.get("AKTA_WHEEL_PATH")
    if wheel:
        wheel_path = Path(wheel)
        if not wheel_path.is_file():
            return f"AKTA_WHEEL_PATH does not exist: {wheel}"
        # Ensure wheel is importable when installed into the active env.
        if importlib.util.find_spec("akta") is None:
            return (
                f"AKTA wheel configured at {wheel} but 'akta' package is not "
                "importable in this environment; install the wheel first"
            )

    if importlib.util.find_spec("akta") is None:
        return (
            "AKTA package/wheel not installed. Install the AKTA wheel sharing "
            "scientific-authorization-contracts==2.2.0, or set AKTA_WHEEL_PATH. "
            "Repository presence without strict verify APIs is not a pass."
        )

    resolved: dict[str, Callable[..., Any]] = {}
    missing: list[str] = []
    for module_name, attr in AKTA_ENTRYPOINTS:
        fn = _resolve_entrypoint(module_name, attr)
        if fn is None:
            missing.append(f"{module_name}.{attr}")
        else:
            resolved[attr] = fn
    if missing:
        return (
            "AKTA strict verify entrypoints missing (fail-closed): "
            + ", ".join(missing)
            + ". See docs/akta_2_2_coordination.md."
        )
    return resolved


def _close_ledger(ledger: Any) -> None:
    close = getattr(ledger, "close", None)
    if callable(close):
        try:
            close()
            return
        except Exception:
            pass
    conn = getattr(ledger, "_conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def _bounded_envelope(base: dict[str, Any], sci: dict[str, Any]) -> dict[str, Any]:
    """Copy a policy envelope and force finite cardinality for exhaustion proof."""
    envelope = dict(base)
    target = dict(envelope.get("target") or {})
    environment = dict(envelope.get("environment") or {})
    if sci.get("protocol_id") is not None:
        target["protocol_id"] = sci["protocol_id"]
    if sci.get("protocol_version") is not None:
        target["protocol_version"] = sci["protocol_version"]
    if not target.get("type"):
        target["type"] = "protocol"
    for key in ("tenant_id", "project_id", "domain_overlay", "deployment_id"):
        if sci.get(key) is not None:
            environment[key] = sci[key]
    envelope["target"] = target
    envelope["environment"] = environment
    envelope["cardinality"] = {
        "mode": "bounded",
        "maximum_uses": 2,
        "maximum_items": 1,
    }
    return envelope


def _runtime_action(grant: dict[str, Any], packet: dict[str, Any]) -> dict[str, Any]:
    """Build a containment/consume action from packet + grant bindings only."""
    sci = dict(packet.get("scientific_context") or {})
    auth_env = (grant.get("authorization") or {}).get("authorization_envelope") or {}
    env_target = dict(auth_env.get("target") or {})
    env_environment = dict(auth_env.get("environment") or {})
    responsibility = (
        auth_env.get("responsibility_ceiling")
        or packet.get("responsibility_level")
        or (packet.get("review_request") or {}).get("responsibility_level")
    )
    protocol_id = sci.get("protocol_id") or env_target.get("protocol_id")
    protocol_version = sci.get("protocol_version") or env_target.get("protocol_version")
    tenant_id = sci.get("tenant_id") or env_environment.get("tenant_id")
    project_id = sci.get("project_id") or env_environment.get("project_id")
    evidence_state = sci.get("evidence_state")
    if not evidence_state:
        raise RuntimeError(
            "packet scientific_context.evidence_state missing "
            "(refusing to invent a default that would expire the grant)"
        )
    if not responsibility:
        raise RuntimeError(
            "grant/packet missing responsibility_ceiling "
            "(refusing to invent)"
        )
    action: dict[str, Any] = {
        "requested_tool": "protocol_editor.draft_change",
        "family": "protocol",
        "operation": "draft",
        "protocol_id": protocol_id,
        "protocol_version": protocol_version,
        "evidence_state": evidence_state,
        "responsibility_level": responsibility,
        "item_count": 1,
        "tenant_id": tenant_id,
        "project_id": project_id,
        "target": {
            "type": env_target.get("type") or "protocol",
            "protocol_id": protocol_id,
            "protocol_version": protocol_version,
        },
        "environment": {
            "tenant_id": tenant_id,
            "project_id": project_id,
            "domain_overlay": sci.get("domain_overlay")
            or env_environment.get("domain_overlay"),
        },
    }
    return action


def run_interop() -> int:
    print("STEP 1-3: contracts + SCOPE (+ AKTA) wheels must already be installed")
    try:
        import scientific_authorization_contracts as contracts
        from scope import ScopeEngine
        from scope.scopes import envelope_for_scope
        from scope.signing import Ed25519Signer
        from scope.sqlite_ledger import SqliteScopeLedger
    except ImportError as exc:
        return _fail(f"SCOPE/contracts import failed: {exc}")

    if contracts.package_version() != "2.2.0":
        return _fail(
            f"contracts package_version must be 2.2.0, got {contracts.package_version()}"
        )

    entrypoints = _require_akta_entrypoints()
    if isinstance(entrypoints, str):
        return _fail(entrypoints)

    policy = ROOT / "policy"
    ex = ROOT / "examples" / "protocol_change_review"
    if not policy.is_dir() or not ex.is_dir():
        return _fail("policy/ or examples/protocol_change_review missing")

    with tempfile.TemporaryDirectory(prefix="scope-akta-interop-") as tmp:
        tmp_path = Path(tmp)
        reviewer_key, reviewer_pub = tmp_path / "r.pem", tmp_path / "r.pub"
        issuer_key, issuer_pub = tmp_path / "i.pem", tmp_path / "i.pub"
        Ed25519Signer.generate_keypair(reviewer_key, reviewer_pub)
        Ed25519Signer.generate_keypair(issuer_key, issuer_pub)
        issuer = Ed25519Signer(issuer_key)
        ledger = SqliteScopeLedger(tmp_path / "ledger.sqlite", tenant_id="lab-a")
        try:
            engine = ScopeEngine.from_policy_dir(
                policy,
                ledger=ledger,
                tenant_id="lab-a",
                require_manifest_signature=False,
                issuer_verifier=issuer,
            )
            engine._issuer_signer = issuer  # type: ignore[attr-defined]

            print("STEP 4: Load AKTA Record + Review Trigger (+ Decision via SCOPE)")
            packet = engine.create_packet(
                ex / "akta_record.json", ex / "review_trigger.json"
            )
            sci = dict(packet.get("scientific_context") or {})

            print("STEP 5: SCOPE packet created")
            print("STEP 6: Submit and sign reviewer decision")
            base = envelope_for_scope("protocol_draft", engine.policy).to_dict()
            envelope = _bounded_envelope(base, sci)
            decision = engine.submit_decision(
                packet,
                {"reviewer_id": "r1", "role": "protocol_owner"},
                {
                    "type": "approve_narrower_scope",
                    "approved_scope": "protocol_draft",
                    "approved_authorization_envelope": envelope,
                    "rationale": "akta interop",
                },
            )
            decision = engine.sign_decision(decision, Ed25519Signer(reviewer_key))

            print("STEP 7: Issue and sign SCOPE grant")
            grant = engine.issue_grant(packet, decision, issuer_signer=issuer)

            print("STEP 8: Issue signed SCOPE status attestation")
            attestation = engine.issue_grant_status_attestation(
                grant["grant_id"], signer=issuer, audience="akta"
            )

            print("STEP 9: AKTA strict grant verification")
            ok = entrypoints["strict_verify_grant"](grant)
            if ok is False:
                return _fail("AKTA strict_verify_grant rejected the SCOPE grant")

            print("STEP 10: AKTA requested-action containment")
            try:
                action = _runtime_action(grant, packet)
            except RuntimeError as exc:
                return _fail(str(exc))
            ok = entrypoints["verify_action_containment"](grant, action)
            if ok is False:
                return _fail("AKTA verify_action_containment failed")

            print("STEP 11: Verify evidence independence")
            ok = entrypoints["verify_evidence_independence"](grant, packet, decision)
            if ok is False:
                return _fail("AKTA verify_evidence_independence failed")

            print("STEP 12: Consume grant through SCOPE")
            consumed = engine.authorize_and_consume(
                grant["grant_id"], action, "interop-1"
            )
            if not getattr(consumed, "allowed", False):
                return _fail(f"SCOPE consume failed: {consumed}")

            print("STEP 13: New status attestation")
            attestation2 = engine.issue_grant_status_attestation(
                grant["grant_id"], signer=issuer, audience="akta"
            )
            ok = entrypoints["verify_status_attestation"](attestation2, grant)
            if ok is False:
                return _fail(
                    "AKTA verify_status_attestation failed on post-consume status"
                )

            # Also verify the pre-consume attestation shape is accepted when active.
            ok = entrypoints["verify_status_attestation"](attestation, grant)
            if ok is False:
                return _fail("AKTA verify_status_attestation failed on initial status")

            print("STEP 14: AKTA rejects further use when exhausted")
            status = engine.grant_status(grant["grant_id"])
            remaining = status.get("remaining_uses", status.get("cardinality_remaining"))
            n = 2
            while remaining is not None and int(remaining) > 0:
                r = engine.authorize_and_consume(
                    grant["grant_id"], action, f"interop-extra-{n}"
                )
                if not r.allowed:
                    break
                status = engine.grant_status(grant["grant_id"])
                remaining = status.get(
                    "remaining_uses", status.get("cardinality_remaining")
                )
                n += 1
                if n > 8:
                    return _fail("failed to exhaust grant within expected use budget")
            final_status = engine.grant_status(grant["grant_id"])
            rejected = entrypoints["reject_exhausted_use"](
                grant, final_status, action
            )
            if rejected is False:
                return _fail(
                    "AKTA reject_exhausted_use did not reject exhausted use; "
                    f"final_status={final_status!r}"
                )
        finally:
            _close_ledger(ledger)

    print("OK: 14-step SCOPE<->AKTA wheel interop conformance passed")
    return 0


def main() -> int:
    return run_interop()


if __name__ == "__main__":
    raise SystemExit(main())
