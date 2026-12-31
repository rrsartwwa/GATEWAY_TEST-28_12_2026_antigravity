"""Offline tests for PR #2 runtime fixes: B4 (PII), B5/B7/B8 (UTC windows, reconcile, gauge), B6 (EU endpoint)."""

from __future__ import annotations

import asyncio
import copy
import json
import threading
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from gateway.app import create_app
from gateway.budget import BudgetExceededError, InMemoryBudgetStore, validate_actual_cost_usd
from gateway.config import load_bundle
from gateway.gemini_provider import GeminiProviderClient, resolve_destination_base_url
from gateway.idempotency import IdempotencyStore
from gateway.identity import StaticTokenVerifier, TokenClaims
from gateway.metrics import MetricsRegistry, sync_frozen_metrics
from gateway.pii import (
    PIIBlockedError,
    is_valid_iban,
    is_valid_luhn_card,
    is_valid_pesel,
    scan_and_apply_pii_policy,
)
from gateway.server import create_production_app
from gateway.stores_sqlite import SQLiteBudgetStore, SQLiteIdempotencyStore
from scripts.reconcile_outcome_unknown import main as reconcile_cli_main
from tests.negative.mock_budget_store import MockBudgetStore
from tests.negative.mock_provider import MockProvider

REPO_ROOT = Path(__file__).resolve().parent.parent

VALID_PESEL = "44051401359"      # Official valid example PESEL
INVALID_PESEL = "44051401358"    # Bad checksum (should NOT trigger false positive)
INVALID_PESEL_DATE = "99133201351"  # Impossible date (month 13, day 32)

VALID_IBAN_PL = "PL61109010140000071219812874"   # mod-97 == 1
INVALID_IBAN_PL = "PL62109010140000071219812874" # bad check digits

VALID_CARD = "4111111111111111"   # valid Luhn Visa test number
INVALID_CARD = "4111111111111112" # bad Luhn check digit

VALID_EMAIL = "jan.kowalski@example.com"
VALID_PHONE = "+48 600 123 456"

EU_DEST = {
    "destination_id": "cloud_primary.gemini_api.eu.v1",
    "provider_product_id": "google.gemini_api.vertex_eu",
    "region": "europe-west4",
}


def _make_bundle_with_pii_action(action: str) -> dict:
    bundle = copy.deepcopy(load_bundle(REPO_ROOT))
    for manifest in bundle["manifests"].values():
        manifest["data_policy"]["pii_policy_action"] = action
    return bundle


def _auth_verifier() -> StaticTokenVerifier:
    return StaticTokenVerifier(
        {
            "tok-prod": TokenClaims(
                sub="u-1",
                agent_id="triage-assistant",
                tenant_id="tenant-pilot",
                scopes=["infer:execute"],
                allowed_envs=["prod"],
            )
        }
    )


# ---------------------------------------------------------------------------
# B4: Deterministic PII baseline validators + no false positives
# ---------------------------------------------------------------------------


def test_pii_validators_checksums_and_no_false_positives() -> None:
    assert is_valid_pesel(VALID_PESEL) is True
    assert is_valid_pesel(INVALID_PESEL) is False
    assert is_valid_pesel(INVALID_PESEL_DATE) is False
    assert is_valid_pesel("12345678901") is False

    assert is_valid_iban(VALID_IBAN_PL) is True
    assert is_valid_iban("PL61 1090 1014 0000 0712 1981 2874") is True
    assert is_valid_iban(INVALID_IBAN_PL) is False

    assert is_valid_luhn_card(VALID_CARD) is True
    assert is_valid_luhn_card("4111-1111-1111-1111") is True
    assert is_valid_luhn_card(INVALID_CARD) is False
    assert is_valid_luhn_card("0000000000000000") is False


def test_pii_scan_no_false_positives_on_non_pii_identifiers() -> None:
    text = f"Zlecenie {INVALID_PESEL}, rachunek {INVALID_IBAN_PL}, numer {INVALID_CARD}, FV/2026-12-001."
    out, detected = scan_and_apply_pii_policy(text, "redact")
    assert detected == []
    assert out == text

    # Also must NOT block when checksums fail.
    out_block, detected_block = scan_and_apply_pii_policy(text, "block")
    assert detected_block == []
    assert out_block == text


def test_pii_redact_strips_raw_values_before_provider_idempotency_and_audit(tmp_path: Path) -> None:
    bundle = _make_bundle_with_pii_action("redact")
    provider = MockProvider()
    idem = SQLiteIdempotencyStore(tmp_path / "idem.db")
    audits: list[dict] = []

    class CaptureAudit:
        def record(self, event: dict) -> None:
            audits.append(event)

    app = create_app(
        bundle=bundle,
        provider=provider,
        token_verifier=_auth_verifier(),
        idempotency_store=idem,
        audit_sink=CaptureAudit(),
        endpoint_env="prod",
    )
    client = TestClient(app)
    raw_input = (
        f"Klient {VALID_EMAIL}, tel {VALID_PHONE}, PESEL {VALID_PESEL}, "
        f"IBAN {VALID_IBAN_PL}, karta {VALID_CARD}, ref {INVALID_PESEL}."
    )
    resp = client.post(
        "/v1/infer",
        json={"input": raw_input},
        headers={"Authorization": "Bearer tok-prod", "Idempotency-Key": "pii-redact-1"},
    )
    assert resp.status_code == 200
    assert provider.call_count == 1
    sent_text = provider.calls[0]["input_text"]

    for secret in (VALID_EMAIL, VALID_PHONE, VALID_PESEL, VALID_IBAN_PL, VALID_CARD):
        assert secret not in sent_text
    assert INVALID_PESEL in sent_text  # non-checksummed 11-digit ref preserved
    assert "[REDACTED_EMAIL]" in sent_text
    assert "[REDACTED_PHONE]" in sent_text
    assert "[REDACTED_PESEL]" in sent_text
    assert "[REDACTED_IBAN]" in sent_text
    assert "[REDACTED_CARD]" in sent_text

    # Audit & idempotency DB must contain zero raw PII.
    audit_dump = json.dumps(audits, ensure_ascii=False)
    for secret in (VALID_EMAIL, VALID_PHONE, VALID_PESEL, VALID_IBAN_PL, VALID_CARD):
        assert secret not in audit_dump

    db_bytes = (tmp_path / "idem.db").read_bytes()
    for secret in (VALID_EMAIL, VALID_PHONE, VALID_PESEL, VALID_IBAN_PL, VALID_CARD):
        assert secret.encode("utf-8") not in db_bytes
    idem.close()


def test_pii_block_returns_422_without_provider_call_or_raw_pii_leak() -> None:
    bundle = _make_bundle_with_pii_action("block")
    provider = MockProvider()
    audits: list[dict] = []

    class CaptureAudit:
        def record(self, event: dict) -> None:
            audits.append(event)

    app = create_app(
        bundle=bundle,
        provider=provider,
        token_verifier=_auth_verifier(),
        audit_sink=CaptureAudit(),
        endpoint_env="prod",
    )
    client = TestClient(app)
    resp = client.post(
        "/v1/infer",
        json={"input": f"Proszę o kontakt: {VALID_EMAIL}, PESEL {VALID_PESEL}."},
        headers={"Authorization": "Bearer tok-prod", "Idempotency-Key": "pii-block-1"},
    )
    assert resp.status_code == 422
    assert provider.call_count == 0
    body = resp.json()
    assert body["error_code"] == "pii_blocked"
    assert set(body["detected_types"]) == {"pesel", "email"}
    assert VALID_EMAIL not in resp.text
    assert VALID_PESEL not in resp.text
    assert VALID_EMAIL not in json.dumps(audits)
    assert VALID_PESEL not in json.dumps(audits)

    with pytest.raises(PIIBlockedError) as exc:
        scan_and_apply_pii_policy(f"IBAN {VALID_IBAN_PL}", "block")
    assert VALID_IBAN_PL not in str(exc.value)


# ---------------------------------------------------------------------------
# B5 + B7 + B8: UTC windows, concurrency, strict reconcile(), CLI & hydration
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("store_kind", ["memory", "sqlite"])
def test_budget_utc_day_and_month_rollover_windows(tmp_path: Path, store_kind: str) -> None:
    # 2026-12-31 23:55:00 UTC
    clock = [datetime(2026, 12, 31, 23, 55, tzinfo=timezone.utc).timestamp()]
    store = (
        InMemoryBudgetStore(now_fn=lambda: clock[0])
        if store_kind == "memory"
        else SQLiteBudgetStore(tmp_path / "utc.db", now_fn=lambda: clock[0])
    )
    try:
        # Spend 0.04 on Dec 31 -> hits daily limit 0.05 for a second 0.02 reserve.
        r1 = store.reserve("ba-1", 0.04, 0.05, 0.06, 0.05)
        store.settle(r1.reservation_id, 0.04)
        with pytest.raises(BudgetExceededError, match="Daily"):
            store.reserve("ba-1", 0.02, 0.05, 0.06, 0.05)

        # Cross UTC midnight to 2027-01-01 00:05:00 UTC -> BOTH daily & monthly windows reset!
        clock[0] = datetime(2027, 1, 1, 0, 5, tzinfo=timezone.utc).timestamp()
        r2 = store.reserve("ba-1", 0.04, 0.05, 0.06, 0.05)
        store.settle(r2.reservation_id, 0.04)

        # Same day Jan 1: cannot exceed daily 0.05.
        with pytest.raises(BudgetExceededError, match="Daily"):
            store.reserve("ba-1", 0.02, 0.05, 0.06, 0.05)

        # Next day Jan 2: daily resets, BUT monthly window (0.04 spent in Jan) blocks 0.03 > 0.06 monthly!
        clock[0] = datetime(2027, 1, 2, 0, 5, tzinfo=timezone.utc).timestamp()
        with pytest.raises(BudgetExceededError, match="Monthly"):
            store.reserve("ba-1", 0.03, 0.05, 0.06, 0.05)

        # Frozen reservation in same UTC day stays counted toward daily commitment.
        r3 = store.reserve("ba-1", 0.02, 0.05, 0.06, 0.05)
        store.freeze(r3.reservation_id)
        with pytest.raises(BudgetExceededError):
            store.reserve("ba-1", 0.01, 0.05, 0.06, 0.05)
    finally:
        if hasattr(store, "close"):
            store.close()


def test_sqlite_budget_concurrent_reservations_respect_daily_limit(tmp_path: Path) -> None:
    store = SQLiteBudgetStore(tmp_path / "conc.db")
    try:
        successes = 0
        exceeded = 0
        lock = threading.Lock()
        barrier = threading.Barrier(10)

        def worker() -> None:
            nonlocal successes, exceeded
            barrier.wait()
            try:
                store.reserve("ba-conc", 0.02, 0.06, 1.0, 0.05)
                with lock:
                    successes += 1
            except BudgetExceededError:
                with lock:
                    exceeded += 1

        threads = [threading.Thread(target=worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Exactly 3 reservations of 0.02 fit inside daily_limit 0.06.
        assert successes == 3
        assert exceeded == 7
    finally:
        store.close()


def test_reconcile_strict_state_machine_cli_and_gauge_hydration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "gw.db"
    store = SQLiteBudgetStore(db_path)

    # 1. Cannot reconcile active 'reserved' or 'settled' reservations.
    r_active = store.reserve("ba-tenant-pilot-triage-prod", 0.05, 1.0, 10.0, 0.05)
    with pytest.raises(ValueError, match="only 'frozen' or 'frozen_expired_unreconciled'"):
        store.reconcile(r_active.reservation_id, "release", operator="ops")
    store.settle(r_active.reservation_id, 0.01)
    with pytest.raises(ValueError, match="only 'frozen' or 'frozen_expired_unreconciled'"):
        store.reconcile(r_active.reservation_id, "settle", actual_cost_usd=0.01, operator="ops")

    # 2. Create one 'frozen' and one 'frozen_expired_unreconciled' reservation.
    r_frozen = store.reserve("ba-tenant-pilot-triage-prod", 0.05, 1.0, 10.0, 0.05)
    store.freeze(r_frozen.reservation_id)
    r_expired = store.reserve("ba-tenant-pilot-triage-prod", 0.05, 1.0, 10.0, 0.05)
    store.freeze(r_expired.reservation_id)
    store.mark_expired_unreconciled(r_expired.reservation_id)
    store.close()

    # B8: Startup gauge hydration picks up both frozen reservations from SQLite!
    monkeypatch.setenv("GATEWAY_ENV", "prod")
    monkeypatch.setenv("GATEWAY_JWT_SECRET", "unit-test-secret-value")
    monkeypatch.setenv("GATEWAY_DB_PATH", str(db_path))
    monkeypatch.delenv("GEMINI_BASE_URL", raising=False)

    app = create_production_app(REPO_ROOT)
    metrics_text = TestClient(app).get("/metrics").text
    assert (
        'gateway_budget_frozen_reservations_count{agent_id="triage-assistant",env="prod",tenant_id="tenant-pilot"} 2'
        in metrics_text
    )

    # CLI --list shows both.
    assert reconcile_cli_main(["--db", str(db_path), "--list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["frozen_reservations"]) == 2

    # CLI reconcile settle on 'frozen'.
    assert (
        reconcile_cli_main(
            [
                "--db",
                str(db_path),
                "--reservation-id",
                r_frozen.reservation_id,
                "--action",
                "settle",
                "--actual-cost",
                "0.012",
                "--operator",
                "rrsartwwa",
                "--note",
                "matched provider invoice",
            ]
        )
        == 0
    )
    out_settle = json.loads(capsys.readouterr().out)
    assert out_settle["state"] == "reconciled_settled"
    assert out_settle["remaining_frozen_count"] == 1

    # CLI reconcile release on 'frozen_expired_unreconciled'.
    assert (
        reconcile_cli_main(
            [
                "--db",
                str(db_path),
                "--reservation-id",
                r_expired.reservation_id,
                "--action",
                "release",
                "--operator",
                "rrsartwwa",
                "--note",
                "no provider charge after 24h",
            ]
        )
        == 0
    )
    out_release = json.loads(capsys.readouterr().out)
    assert out_release["state"] == "reconciled_released"
    assert out_release["remaining_frozen_count"] == 0

    # Double reconciliation MUST be rejected.
    store2 = SQLiteBudgetStore(db_path)
    with pytest.raises(ValueError, match="only 'frozen' or 'frozen_expired_unreconciled'"):
        store2.reconcile(r_frozen.reservation_id, "release", operator="rrsartwwa")
    with pytest.raises(ValueError, match="only 'frozen' or 'frozen_expired_unreconciled'"):
        store2.reconcile(r_expired.reservation_id, "settle", actual_cost_usd=0.01, operator="rrsartwwa")

    audit = store2.get_reconciliation_audit()
    assert len(audit) == 2
    assert {a["new_state"] for a in audit} == {"reconciled_settled", "reconciled_released"}

    # Gauge sync after reconciliation drops back to 0.
    bundle = load_bundle(REPO_ROOT)
    metrics = MetricsRegistry()
    sync_frozen_metrics(store2, metrics, bundle)
    assert (
        metrics.get_gauge(
            "gateway_budget_frozen_reservations_count",
            {"tenant_id": "tenant-pilot", "agent_id": "triage-assistant", "env": "prod"},
        )
        == 0.0
    )
    store2.close()


# ---------------------------------------------------------------------------
# B6: Frozen EU destination endpoint policy & fail-closed GEMINI_BASE_URL
# ---------------------------------------------------------------------------


def test_b6_prod_forbids_gemini_base_url_override_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(RuntimeError, match="forbidden in prod"):
        resolve_destination_base_url(
            EU_DEST,
            endpoint_env="prod",
            env_override="https://evil.example.com/v1",
        )

    monkeypatch.setenv("GATEWAY_ENV", "prod")
    monkeypatch.setenv("GATEWAY_JWT_SECRET", "unit-test-secret-value")
    monkeypatch.setenv("GATEWAY_DB_PATH", str(tmp_path / "gw.db"))
    monkeypatch.setenv("GEMINI_BASE_URL", "https://evil.example.com/v1")

    with pytest.raises(RuntimeError, match="GEMINI_BASE_URL override is forbidden in prod"):
        create_production_app(REPO_ROOT)


def test_b6_eval_allows_gemini_base_url_override_and_prod_uses_frozen_eu_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. In prod without override, uses frozen EU Vertex endpoint from destination YAML.
    assert (
        resolve_destination_base_url(EU_DEST, endpoint_env="prod", env_override=None)
        == "https://europe-west4-aiplatform.googleapis.com/v1/publishers/google"
    )

    # 2. In eval with override, routes to override URL.
    captured_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_urls.append(str(request.url))
        return httpx.Response(
            200,
            json={
                "modelVersion": "gemini-2.5-flash-001",
                "candidates": [{"content": {"parts": [{"text": "{}"}]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5},
            },
        )

    monkeypatch.setenv("GEMINI_BASE_URL", "http://127.0.0.1:9999/mock-vertex")

    async def exercise() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            adapter = GeminiProviderClient(api_key="dummy-offline-key", endpoint_env="eval", http_client=client)
            await adapter.generate("gemini-2.5-flash", "p", "i", {}, 0.2, 128, EU_DEST, 5000)

    asyncio.run(exercise())
    assert captured_urls == ["http://127.0.0.1:9999/mock-vertex/models/gemini-2.5-flash:generateContent"]


# ---------------------------------------------------------------------------
# Review checkpoint regressions (points 2, 3, 4)
# ---------------------------------------------------------------------------


def test_pii_redact_different_raw_pii_same_idempotency_key_returns_409(tmp_path: Path) -> None:
    bundle = _make_bundle_with_pii_action("redact")
    provider = MockProvider()
    idem = SQLiteIdempotencyStore(tmp_path / "idem_conflict.db")
    audits: list[dict] = []

    class CaptureAudit:
        def record(self, event: dict) -> None:
            audits.append(event)

    app = create_app(
        bundle=bundle,
        provider=provider,
        token_verifier=_auth_verifier(),
        idempotency_store=idem,
        audit_sink=CaptureAudit(),
        endpoint_env="prod",
    )
    client = TestClient(app)
    pesel_a = "44051401359"
    pesel_b = "02070803628"  # second valid PESEL
    assert is_valid_pesel(pesel_a) and is_valid_pesel(pesel_b)

    r1 = client.post(
        "/v1/infer",
        json={"input": f"Klient PESEL {pesel_a} prosi o kontakt."},
        headers={"Authorization": "Bearer tok-prod", "Idempotency-Key": "same-key-diff-pii"},
    )
    assert r1.status_code == 200
    assert provider.call_count == 1

    r2 = client.post(
        "/v1/infer",
        json={"input": f"Klient PESEL {pesel_b} prosi o kontakt."},
        headers={"Authorization": "Bearer tok-prod", "Idempotency-Key": "same-key-diff-pii"},
    )
    assert r2.status_code == 409
    assert r2.json()["error_code"] == "idempotency_conflict"
    assert provider.call_count == 1

    # Raw PESEL values must NOT appear in SQLite DB or audit log.
    db_bytes = (tmp_path / "idem_conflict.db").read_bytes()
    assert pesel_a.encode("utf-8") not in db_bytes
    assert pesel_b.encode("utf-8") not in db_bytes
    audit_dump = json.dumps(audits)
    assert pesel_a not in audit_dump
    assert pesel_b not in audit_dump
    idem.close()


def test_metrics_scrape_refreshes_after_external_cli_reconcile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "live_metrics.db"
    seed = SQLiteBudgetStore(db_path)
    res = seed.reserve("ba-tenant-pilot-triage-prod", 0.05, 1.0, 10.0, 0.05)
    seed.freeze(res.reservation_id)
    seed.close()

    monkeypatch.setenv("GATEWAY_ENV", "prod")
    monkeypatch.setenv("GATEWAY_JWT_SECRET", "unit-test-secret-value")
    monkeypatch.setenv("GATEWAY_DB_PATH", str(db_path))
    monkeypatch.delenv("GEMINI_BASE_URL", raising=False)

    app = create_production_app(REPO_ROOT)
    client = TestClient(app)

    before = client.get("/metrics").text
    assert (
        'gateway_budget_frozen_reservations_count{agent_id="triage-assistant",env="prod",tenant_id="tenant-pilot"} 1'
        in before
    )

    # External CLI reconciles without restarting the running FastAPI app.
    assert (
        reconcile_cli_main(
            [
                "--db",
                str(db_path),
                "--reservation-id",
                res.reservation_id,
                "--action",
                "release",
                "--operator",
                "rrsartwwa",
                "--note",
                "verified no charge",
            ]
        )
        == 0
    )
    capsys.readouterr()

    after = client.get("/metrics").text
    assert (
        'gateway_budget_frozen_reservations_count{agent_id="triage-assistant",env="prod",tenant_id="tenant-pilot"} 0'
        in after
    )


@pytest.mark.parametrize(
    "bad_value",
    [-0.01, "-0.0001", float("nan"), float("inf"), float("-inf"), "NaN", "inf", "abc", True],
)
def test_validate_actual_cost_usd_rejects_invalid_values(bad_value) -> None:
    with pytest.raises(ValueError):
        validate_actual_cost_usd(bad_value)


def test_reconcile_decimal_precision_and_mock_budget_store_parity(tmp_path: Path) -> None:
    assert validate_actual_cost_usd(Decimal("0.0125")) == pytest.approx(0.0125)
    assert validate_actual_cost_usd("0.0000") == 0.0

    mock_store = MockBudgetStore()
    r = mock_store.reserve("ba-1", 0.05, 1.0, 10.0, 0.05)
    mock_store.freeze(r.reservation_id)
    assert mock_store.get_frozen_reservations_count("ba-1") == 1
    mock_store.mark_expired_unreconciled(r.reservation_id)
    assert mock_store.get_frozen_reservations_count("ba-1") == 1
    updated = mock_store.reconcile(
        r.reservation_id, "settle", actual_cost_usd=Decimal("0.0125"), operator="ops"
    )
    assert updated.state == "reconciled_settled"
    assert updated.actual_cost_usd == pytest.approx(0.0125)
    assert mock_store.get_frozen_reservations_count("ba-1") == 0

    sqlite_store = SQLiteBudgetStore(tmp_path / "dec.db")
    r2 = sqlite_store.reserve("ba-1", 0.05, 1.0, 10.0, 0.05)
    sqlite_store.freeze(r2.reservation_id)
    with pytest.raises(ValueError):
        sqlite_store.reconcile(r2.reservation_id, "settle", actual_cost_usd=float("nan"), operator="ops")
    sqlite_store.close()


def test_metrics_returns_200_when_budget_store_sync_raises() -> None:
    bundle = load_bundle(REPO_ROOT)
    metrics = MetricsRegistry()
    budget = MockBudgetStore()
    budget.set_unavailable(True)
    app = create_app(
        bundle=bundle,
        provider=MockProvider(),
        token_verifier=_auth_verifier(),
        budget_store=budget,
        metrics_registry=metrics,
        endpoint_env="prod",
    )
    client = TestClient(app)

    # Record a budget_store_unavailable event (HTTP 503 on /v1/infer).
    infer_resp = client.post(
        "/v1/infer",
        json={"input": "ticket during db outage"},
        headers={"Authorization": "Bearer tok-prod", "Idempotency-Key": "db-down-1"},
    )
    assert infer_resp.status_code == 503

    # Simulate the backing store raising during /metrics gauge refresh.
    def _boom(_account_id: str | None = None) -> int:
        raise RuntimeError("sqlite disk I/O error")

    budget.get_frozen_reservations_count = _boom  # type: ignore[method-assign]

    scrape = client.get("/metrics")
    assert scrape.status_code == 200
    assert 'gateway_budget_store_unavailable_total{env="prod",operation="reserve"} 1' in scrape.text
