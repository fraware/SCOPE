"""P0-G: atomic cardinality consumption under concurrent load."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pytest

from scope import ScopeEngine
from scope.sqlite_ledger import SqliteScopeLedger

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy"
EX = ROOT / "examples" / "protocol_change_review"


def test_sqlite_try_consume_no_overconsumption_concurrent(tmp_path: Path) -> None:
    db = tmp_path / "card.sqlite"
    # Two independent connections share the DB file; BEGIN IMMEDIATE serializes.
    ledgers = [SqliteScopeLedger(db, tenant_id="default") for _ in range(8)]
    grant_id = "SCOPE-GRANT-CARD-1"
    max_uses = 1

    def worker(ledger: SqliteScopeLedger) -> bool:
        result = ledger.try_consume_grant_use(grant_id, max_uses=max_uses)
        return bool(result.get("consumed"))

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(worker, ledgers[i % len(ledgers)]) for i in range(40)]
        outcomes = [f.result() for f in as_completed(futures)]

    assert sum(1 for ok in outcomes if ok) == 1
    assert ledgers[0].grant_use_count(grant_id) == 1
    for ledger in ledgers:
        ledger.close()


def test_sqlite_bounded_cardinality_exactly_n(tmp_path: Path) -> None:
    db = tmp_path / "card-n.sqlite"
    ledger = SqliteScopeLedger(db)
    grant_id = "SCOPE-GRANT-CARD-N"
    max_uses = 3

    def worker() -> bool:
        # Fresh connection per attempt for true contention.
        other = SqliteScopeLedger(db)
        try:
            return bool(other.try_consume_grant_use(grant_id, max_uses=max_uses).get("consumed"))
        finally:
            other.close()

    with ThreadPoolExecutor(max_workers=12) as pool:
        outcomes = list(pool.map(lambda _: worker(), range(30)))

    assert sum(1 for ok in outcomes if ok) == 3
    assert ledger.grant_use_count(grant_id) == 3
    ledger.close()


def test_engine_check_grant_atomic_single_use(tmp_path: Path) -> None:
    engine = ScopeEngine.from_policy_dir(POLICY)
    from scope.sqlite_ledger import SqliteScopeLedger

    engine.ledger = SqliteScopeLedger(tmp_path / "engine-card.sqlite")
    packet = engine.create_packet(EX / "akta_record.json", EX / "review_trigger.json")
    decision = engine.submit_decision(
        packet,
        {"reviewer_id": "r1", "role": "protocol_owner"},
        {
            "type": "approve_narrower_scope",
            "approved_scope": "protocol_draft",
            "rationale": "single use",
        },
    )
    grant = engine.issue_grant(packet, decision, constraints={"single_use": True})
    # Force single-use cardinality on the runtime envelope for this test.
    from scope.grant_finalizer import thaw_grant

    grant = thaw_grant(grant)
    auth = dict(grant.get("authorization") or {})
    env = dict(auth.get("authorization_envelope") or {})
    env["cardinality"] = {"mode": "single", "maximum_uses": 1}
    auth["authorization_envelope"] = env
    grant["authorization"] = auth
    grant["constraints"] = {**(grant.get("constraints") or {}), "single_use": True}

    tool = grant["authorization"]["allowed_tools"][0]
    context = {
        "protocol_version": packet["scientific_context"].get("protocol_version"),
        "evidence_state": packet["scientific_context"].get("evidence_state"),
    }

    def worker() -> bool:
        result = engine.check_grant_detailed(grant, tool, context)
        return bool(result.get("allowed"))

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(lambda _: worker(), range(20)))

    assert sum(1 for ok in outcomes if ok) == 1
    assert engine.ledger.grant_use_count(grant["grant_id"]) == 1


@pytest.mark.live_postgres
def test_postgres_try_consume_no_overconsumption_concurrent() -> None:
    from scope.config import ledger_database_url, live_postgres_required
    from scope.postgres_ledger import PostgresScopeLedger

    dsn = ledger_database_url()
    if not dsn:
        if live_postgres_required():
            pytest.fail(
                "Institutional profile requires SCOPE_LEDGER_DATABASE_URL "
                "or SCOPE_POSTGRES_URL"
            )
        pytest.skip("Live Postgres not configured (SCOPE_LEDGER_DATABASE_URL unset)")
    try:
        ledgers = [
            PostgresScopeLedger(dsn, tenant_id="p0g-card") for _ in range(4)
        ]
    except Exception as exc:  # pragma: no cover
        if live_postgres_required():
            pytest.fail(f"Postgres required but unavailable: {exc}")
        pytest.skip(f"Postgres unavailable: {exc}")

    grant_id = "SCOPE-GRANT-PG-CARD-1"
    try:
        def worker(ledger: PostgresScopeLedger) -> bool:
            result = ledger.try_consume_grant_use(grant_id, max_uses=1)
            return bool(result.get("consumed"))

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(worker, ledgers[i % len(ledgers)]) for i in range(24)]
            outcomes = [f.result() for f in as_completed(futures)]

        assert sum(1 for ok in outcomes if ok) == 1
        assert ledgers[0].grant_use_count(grant_id) == 1
    finally:
        for ledger in ledgers:
            ledger.close()
