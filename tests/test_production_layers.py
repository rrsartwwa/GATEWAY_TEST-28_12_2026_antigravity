"""Tests for production layers: GeminiProviderClient, SQLite stores, HS256 JWT, and Prometheus /metrics."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from gateway.app import create_app
from gateway.budget import BudgetExceededError, BudgetStoreUnavailableError
from gateway.config import load_bundle
from gateway.gemini_provider import GeminiProviderClient
from gateway.idempotency import IdempotencyConflictError, IdempotencyInFlightError
from gateway.identity import CredentialError
from gateway.jwt_auth import HS256TokenVerifier, mint_hs256_token
from gateway.metrics import MetricsRegistry
from gateway.provider import (
    ProviderAuthError,
    ProviderTimeoutAfterSendError,
    ProviderTransientError,
)
from gateway.stores_sqlite import SQLiteBudgetStore, SQLiteIdempotencyStore
from tests.negative.mock_budget_store import MockBudgetStore
from tests.negative.mock_provider import MockProvider

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_SECRET = "test-jwt-secret-key-for-unit-tests-only"


def _run(coro):
    return asyncio.run(coro)


FROZEN_EU_DESTINATION = {
    "destination_id": "cloud_primary.gemini_api.eu.v1",
    "provider_product_id": "google.gemini_api.vertex_eu",
    "region": "europe-west4",
}


def _sample_schema() -> dict:
    return {
        "type": "object",
        "required": ["category", "priority", "summary", "requires_escalation"],
        "properties": {
            "category": {"type": "string"},
            "priority": {"type": "string"},
            "summary": {"type": "string"},
            "requires_escalation": {"type": "boolean"},
        },
        "additionalProperties": False,
    }


def _valid_gemini_envelope(model_version: str = "gemini-2.5-flash-001", finish_reason: str = "STOP") -> dict:
    body = {
        "category": "billing",
        "priority": "high",
        "summary": "Duplicate invoice charge reported by customer.",
        "requires_escalation": False,
    }
    return {
        "modelVersion": model_version,
        "candidates": [
            {
                "content": {"parts": [{"text": json.dumps(body)}]},
                "finishReason": finish_reason,
            }
        ],
        "usageMetadata": {
            "promptTokenCount": 120,
            "candidatesTokenCount": 45,
        },
    }


# ---------------------------------------------------------------------------
# GeminiProviderClient tests
# ---------------------------------------------------------------------------


def test_gemini_provider_valid_structured_response() -> None:
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["api_key"] = request.headers.get("x-goog-api-key")
        captured["json"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json=_valid_gemini_envelope())

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            adapter = GeminiProviderClient(api_key="test-key", http_client=client)
            return await adapter.generate(
                model="gemini-2.5-flash",
                prompt="Classify ticket.",
                input_text="Double charge on invoice.",
                schema=_sample_schema(),
                temperature=0.2,
                max_output_tokens=512,
                destination=FROZEN_EU_DESTINATION,
                timeout_ms=5000,
            )

    resp = _run(exercise())
    assert captured["url"].startswith(
        "https://europe-west4-aiplatform.googleapis.com/v1/publishers/google"
    )
    assert captured["url"].endswith("/models/gemini-2.5-flash:generateContent")
    assert captured["api_key"] == "test-key"
    gen_cfg = captured["json"]["generationConfig"]
    assert gen_cfg["responseMimeType"] == "application/json"
    assert gen_cfg["responseJsonSchema"] == _sample_schema()
    assert gen_cfg["temperature"] == 0.2
    assert gen_cfg["maxOutputTokens"] == 512
    assert resp.provider_reported_model == "gemini-2.5-flash-001"
    assert resp.input_tokens == 120
    assert resp.output_tokens == 45
    assert resp.finish_reason == "stop"


def test_gemini_provider_max_tokens_maps_to_length() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_valid_gemini_envelope(finish_reason="MAX_TOKENS"))

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            adapter = GeminiProviderClient(api_key="test-key", http_client=client)
            return await adapter.generate("gemini-2.5-flash", "p", "i", _sample_schema(), 0.2, 512, FROZEN_EU_DESTINATION, 5000)

    resp = _run(exercise())
    assert resp.finish_reason == "length"


def test_gemini_provider_missing_model_version_fails_closed_value() -> None:
    envelope = _valid_gemini_envelope()
    del envelope["modelVersion"]

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=envelope)

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            adapter = GeminiProviderClient(api_key="test-key", http_client=client)
            return await adapter.generate("gemini-2.5-flash", "p", "i", _sample_schema(), 0.2, 512, FROZEN_EU_DESTINATION, 5000)

    resp = _run(exercise())
    assert resp.provider_reported_model == ""


@pytest.mark.parametrize("status_code", [401, 403])
def test_gemini_provider_auth_errors(status_code: int) -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, json={"error": {"message": "bad key"}})

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            adapter = GeminiProviderClient(api_key="test-key", http_client=client)
            return await adapter.generate("gemini-2.5-flash", "p", "i", _sample_schema(), 0.2, 512, FROZEN_EU_DESTINATION, 5000)

    with pytest.raises(ProviderAuthError, match="credential_revoked_or_expired"):
        _run(exercise())


def test_gemini_provider_429_parses_retry_after() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "1.5"}, json={"error": "rate limit"})

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            adapter = GeminiProviderClient(api_key="test-key", http_client=client)
            return await adapter.generate("gemini-2.5-flash", "p", "i", _sample_schema(), 0.2, 512, FROZEN_EU_DESTINATION, 5000)

    with pytest.raises(ProviderTransientError) as exc_info:
        _run(exercise())
    assert exc_info.value.retry_after_ms == 1500


def test_gemini_provider_read_timeout_is_outcome_unknown() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            adapter = GeminiProviderClient(api_key="test-key", http_client=client)
            return await adapter.generate("gemini-2.5-flash", "p", "i", _sample_schema(), 0.2, 512, FROZEN_EU_DESTINATION, 5000)

    with pytest.raises(ProviderTimeoutAfterSendError):
        _run(exercise())


def test_gemini_provider_connect_error_is_transient() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            adapter = GeminiProviderClient(api_key="test-key", http_client=client)
            return await adapter.generate("gemini-2.5-flash", "p", "i", _sample_schema(), 0.2, 512, FROZEN_EU_DESTINATION, 5000)

    with pytest.raises(ProviderTransientError):
        _run(exercise())


def test_gemini_provider_missing_api_key_raises_auth_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    adapter = GeminiProviderClient(api_key=None)
    with pytest.raises(ProviderAuthError, match="credential_revoked_or_expired"):
        _run(adapter.generate("gemini-2.5-flash", "p", "i", _sample_schema(), 0.2, 512, FROZEN_EU_DESTINATION, 5000))


# ---------------------------------------------------------------------------
# SQLite durable stores tests
# ---------------------------------------------------------------------------


def test_sqlite_idempotency_persistence_conflict_replay_and_ttl_archive(tmp_path: Path) -> None:
    db_file = tmp_path / "gw.db"
    clock = [1000.0]
    key = ("tenant-pilot", "triage-assistant", "prod", "/v1/infer", "k-1")

    store1 = SQLiteIdempotencyStore(db_file, ttl_seconds=86400.0, now_fn=lambda: clock[0])
    status, _ = store1.begin(key, "hash-a")
    assert status == "new"
    with pytest.raises(IdempotencyInFlightError):
        store1.begin(key, "hash-a")
    store1.mark_outcome_unknown(key, 504, {"error_code": "outcome_unknown"}, "res-1")
    store1.close()

    # Reopen simulates process restart.
    store2 = SQLiteIdempotencyStore(db_file, ttl_seconds=86400.0, now_fn=lambda: clock[0])
    status2, rec2 = store2.begin(key, "hash-a")
    assert status2 == "outcome_unknown"
    assert rec2.reservation_id == "res-1"
    with pytest.raises(IdempotencyConflictError):
        store2.begin(key, "hash-different")

    # Advance past 24h TTL -> archived as frozen_expired_unreconciled.
    clock[0] += 86401.0
    status3, _ = store2.begin(key, "hash-b")
    assert status3 == "new"
    archive = store2.get_expired_archive()
    assert len(archive) == 1
    assert archive[0].state == "frozen_expired_unreconciled"
    assert archive[0].expired_unreconciled is True
    assert archive[0].reservation_id == "res-1"
    store2.complete(key, 200, {"ok": True})
    status4, rec4 = store2.begin(key, "hash-b")
    assert status4 == "replay"
    assert rec4.response_body == {"ok": True}
    store2.close()


def test_sqlite_budget_persistence_and_frozen_durability(tmp_path: Path) -> None:
    db_file = tmp_path / "budget.db"
    store1 = SQLiteBudgetStore(db_file)
    r1 = store1.reserve("ba-1", 0.05, 0.10, 1.0, 0.05)
    store1.settle(r1.reservation_id, 0.01)
    r2 = store1.reserve("ba-1", 0.05, 0.10, 1.0, 0.05)
    store1.freeze(r2.reservation_id)
    store1.close()

    store2 = SQLiteBudgetStore(db_file)
    assert store2.get_spent_usd("ba-1") == pytest.approx(0.01)
    assert store2.get_frozen_usd("ba-1") == pytest.approx(0.05)
    assert store2.get_frozen_reservations_count("ba-1") == 1
    # 0.01 spent + 0.05 frozen + 0.05 new = 0.11 > 0.10 daily limit -> rejected!
    with pytest.raises(BudgetExceededError):
        store2.reserve("ba-1", 0.05, 0.10, 1.0, 0.05)
    with pytest.raises(ValueError, match="manual reconciliation"):
        store2.release(r2.reservation_id)
    store2.set_unavailable(True)
    with pytest.raises(BudgetStoreUnavailableError):
        store2.reserve("ba-1", 0.01, 1.0, 1.0, 0.05)
    store2.close()


# ---------------------------------------------------------------------------
# HS256TokenVerifier tests
# ---------------------------------------------------------------------------


def test_hs256_jwt_valid_expired_revoked_tampered_and_env_spoof() -> None:
    now = [1_700_000_000.0]
    verifier = HS256TokenVerifier(TEST_SECRET, now_fn=lambda: now[0])

    valid_tok = mint_hs256_token(
        TEST_SECRET,
        sub="user-1",
        agent_id="triage-assistant",
        tenant_id="tenant-pilot",
        scopes=["infer:execute"],
        allowed_envs=["prod"],
        exp_seconds=300,
        jti="jti-1",
        extra_claims={"env": "eval"},
        now_fn=lambda: now[0],
    )
    claims = verifier.verify(valid_tok)
    assert claims.sub == "user-1"
    assert claims.agent_id == "triage-assistant"
    assert claims.tenant_id == "tenant-pilot"
    assert claims.scopes == ["infer:execute"]
    assert claims.allowed_envs == ["prod"]
    assert claims.claimed_env == "eval"

    # Tampered token rejected.
    header, payload, sig = valid_tok.split(".")
    with pytest.raises(CredentialError) as exc:
        verifier.verify(f"{header}.{payload}.bad{sig}")
    assert exc.value.code == "invalid_token"

    # Revoked jti -> credential_revoked_or_expired.
    verifier.revoke_jti("jti-1")
    with pytest.raises(CredentialError) as exc:
        verifier.verify(valid_tok)
    assert exc.value.code == "credential_revoked_or_expired"

    # Expired token -> credential_revoked_or_expired.
    fresh_tok = mint_hs256_token(
        TEST_SECRET,
        sub="user-2",
        agent_id="triage-assistant",
        tenant_id="tenant-pilot",
        scopes=["infer:execute"],
        allowed_envs=["prod"],
        exp_seconds=60,
        now_fn=lambda: now[0],
    )
    now[0] += 61.0
    with pytest.raises(CredentialError) as exc:
        verifier.verify(fresh_tok)
    assert exc.value.code == "credential_revoked_or_expired"


# ---------------------------------------------------------------------------
# Prometheus /metrics integration tests
# ---------------------------------------------------------------------------


def test_metrics_endpoint_exposes_all_p0_alert_metrics() -> None:
    bundle = load_bundle(REPO_ROOT)
    metrics = MetricsRegistry()
    provider = MockProvider()
    budget = MockBudgetStore()
    verifier = HS256TokenVerifier(TEST_SECRET)
    token = mint_hs256_token(
        TEST_SECRET,
        sub="ops-tester",
        agent_id="triage-assistant",
        tenant_id="tenant-pilot",
        scopes=["infer:execute"],
        allowed_envs=["prod"],
    )
    app = create_app(
        bundle=bundle,
        provider=provider,
        token_verifier=verifier,
        budget_store=budget,
        endpoint_env="prod",
        metrics_registry=metrics,
        sleep_fn=lambda _: None,
    )
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {token}"}

    # Trigger budget_store_unavailable (503)
    budget.set_unavailable(True)
    r = client.post("/v1/infer", json={"input": "t1"}, headers={**headers, "Idempotency-Key": "m-1"})
    assert r.status_code == 503
    budget.set_unavailable(False)

    # Trigger outcome_unknown (504)
    provider.enqueue(ProviderTimeoutAfterSendError("boom"))
    r = client.post("/v1/infer", json={"input": "t2"}, headers={**headers, "Idempotency-Key": "m-2"})
    assert r.status_code == 504

    # Trigger provider_auth_failed (502)
    provider.enqueue(ProviderAuthError("credential_revoked_or_expired"))
    r = client.post("/v1/infer", json={"input": "t3"}, headers={**headers, "Idempotency-Key": "m-3"})
    assert r.status_code == 502

    # Trigger model_mismatch (502)
    provider.enqueue(
        provider.build_valid_response(provider_reported_model="rogue-model-v9")
    )
    r = client.post("/v1/infer", json={"input": "t4"}, headers={**headers, "Idempotency-Key": "m-4"})
    assert r.status_code == 502

    # Scrape /metrics
    scrape = client.get("/metrics")
    assert scrape.status_code == 200
    assert "text/plain" in scrape.headers["content-type"]
    text = scrape.text

    assert 'gateway_budget_store_unavailable_total{env="prod",operation="reserve"} 1' in text
    assert 'gateway_outcome_unknown_total{agent_id="triage-assistant",env="prod",tenant_id="tenant-pilot"} 1' in text
    assert 'gateway_budget_frozen_reservations_count{agent_id="triage-assistant",env="prod",tenant_id="tenant-pilot"} 1' in text
    assert (
        'gateway_provider_auth_failed_total{destination_id="cloud_primary.gemini_api.eu.v1",'
        'error_code="credential_revoked_or_expired",provider_product_id="google.gemini_api.vertex_eu"} 1'
        in text
    )
    assert (
        'gateway_model_mismatch_total{agent_id="triage-assistant",destination_id="cloud_primary.gemini_api.eu.v1",'
        'env="prod",requested_model="gemini-2.5-flash",tenant_id="tenant-pilot"} 1'
        in text
    )
