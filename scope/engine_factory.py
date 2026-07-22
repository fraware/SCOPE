"""Per-request engine factory for REST multi-tenant operation.

In production, tenant/policy/ledger are server-controlled. Client headers such as
``X-Scope-Policy-Dir``, ``X-Scope-Ledger-Path``, ``X-Scope-Tenant-Id``, and
``X-Scope-Caller-Id`` are never authoritative.
"""

from __future__ import annotations

import os
from pathlib import Path

from scope import ScopeEngine, create_session_store
from scope.errors import ScopeValidationError


class EngineFactory:
    """Create ScopeEngine instances from server-controlled configuration."""

    def __init__(
        self,
        *,
        default_policy_dir: str | Path | None = None,
        default_ledger_path: str | Path | None = None,
        default_session_store: str = "memory",
        default_session_dir: str | Path | None = None,
        tenant_policy_map: dict[str, dict[str, str]] | None = None,
    ) -> None:
        self.default_policy_dir = (
            Path(default_policy_dir)
            if default_policy_dir
            else Path(__file__).resolve().parents[1] / "policy"
        )
        self.default_ledger_path = Path(default_ledger_path) if default_ledger_path else None
        self.default_session_store = default_session_store
        self.default_session_dir = default_session_dir
        self.tenant_policy_map = tenant_policy_map or self._load_tenant_map()
        self._engines: dict[tuple[str, str, str, str, str], ScopeEngine] = {}

    def _load_tenant_map(self) -> dict[str, dict[str, str]]:
        raw = os.environ.get("SCOPE_TENANT_POLICY_MAP")
        if not raw:
            return {}
        import json

        try:
            data = json.loads(raw)
            return {str(k): dict(v) for k, v in data.items()}
        except (json.JSONDecodeError, TypeError, ValueError):
            return {}

    def _resolve_config(
        self,
        *,
        authenticated_tenant_id: str | None,
        policy_bundle_id: str | None = None,
    ) -> tuple[Path, str | None, str, str, str | None]:
        tenant_id = authenticated_tenant_id or os.environ.get("SCOPE_TENANT_ID")
        policy_dir = self._env_policy_dir()
        ledger_path = self._env_ledger_path()

        if tenant_id and tenant_id in self.tenant_policy_map:
            mapping = self.tenant_policy_map[tenant_id]
            if mapping.get("policy_dir"):
                policy_dir = Path(mapping["policy_dir"])
            if mapping.get("policy_bundle_id") and policy_bundle_id:
                if mapping["policy_bundle_id"] != policy_bundle_id:
                    raise ScopeValidationError(
                        f"policy_bundle_id {policy_bundle_id} not authorized for tenant"
                    )
            if mapping.get("ledger_path"):
                ledger_path = mapping["ledger_path"]

        if policy_bundle_id and not tenant_id:
            # Server-controlled bundle registry
            bundle_root = Path(
                os.environ.get("SCOPE_POLICY_BUNDLE_ROOT", str(self.default_policy_dir))
            )
            candidate = bundle_root / policy_bundle_id
            if candidate.is_dir():
                policy_dir = candidate

        store_type = os.environ.get("SCOPE_SESSION_STORE", self.default_session_store)
        session_dir = str(os.environ.get("SCOPE_SESSION_DIR") or self.default_session_dir or "")
        return policy_dir, ledger_path, store_type, session_dir, tenant_id

    def from_authenticated_principal(
        self,
        *,
        tenant_id: str | None,
        policy_bundle_id: str | None = None,
    ) -> ScopeEngine:
        policy_dir, ledger_path, store_type, session_dir, resolved_tenant = self._resolve_config(
            authenticated_tenant_id=tenant_id,
            policy_bundle_id=policy_bundle_id,
        )
        cache_key = (
            str(policy_dir),
            str(ledger_path or ""),
            store_type,
            session_dir,
            str(resolved_tenant or ""),
        )
        cached = self._engines.get(cache_key)
        if cached is not None:
            return cached
        session_store = create_session_store(store_type, session_dir or None)
        engine = ScopeEngine.from_policy_dir(
            policy_dir,
            ledger_path=ledger_path,
            session_store=session_store,
            tenant_id=resolved_tenant,
        )
        self._engines[cache_key] = engine
        return engine

    def from_headers(self, headers: dict[str, str]) -> ScopeEngine:
        """
        Resolve engine for a request.

        Spoofable headers (``X-Scope-Tenant-Id``, ``X-Scope-Policy-Dir``,
        ``X-Scope-Ledger-Path``, ``X-Scope-Caller-Id``) are ignored as authority.
        Tenant must come from verified credentials attached by REST auth middleware.
        """
        # Deliberately do not read X-Scope-* path/tenant headers as authoritative.
        policy_bundle_id = headers.get("x-scope-policy-bundle-id") or headers.get(
            "X-Scope-Policy-Bundle-Id"
        )
        auth_tenant = headers.get("x-scope-authenticated-tenant-id") or headers.get(
            "X-Scope-Authenticated-Tenant-Id"
        )
        return self.from_authenticated_principal(
            tenant_id=auth_tenant,
            policy_bundle_id=policy_bundle_id,
        )

    def clear_cache(self) -> None:
        self._engines.clear()

    def _env_policy_dir(self) -> Path:
        raw = os.environ.get("SCOPE_POLICY_DIR")
        return Path(raw) if raw else self.default_policy_dir

    def _env_ledger_path(self) -> str | None:
        return os.environ.get("SCOPE_LEDGER_PATH") or (
            str(self.default_ledger_path) if self.default_ledger_path else None
        )

    def default_engine(self) -> ScopeEngine:
        return self.from_authenticated_principal(tenant_id=os.environ.get("SCOPE_TENANT_ID"))
