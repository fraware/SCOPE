"""PostgreSQL ledger adapter smoke tests (no live DB required)."""

from __future__ import annotations

import pytest

from scope.errors import LedgerError
from scope.postgres_ledger import PostgresScopeLedger, is_postgres_dsn


def test_postgres_dsn_detection() -> None:
    assert is_postgres_dsn("postgresql://localhost/scope")
    assert is_postgres_dsn("postgres://user:pass@db/scope")
    assert not is_postgres_dsn("sqlite:///tmp.db")
    assert not is_postgres_dsn(None)


def test_postgres_ledger_requires_dsn(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SCOPE_LEDGER_DATABASE_URL", raising=False)
    with pytest.raises(LedgerError, match="SCOPE_LEDGER_DATABASE_URL"):
        PostgresScopeLedger(None)
