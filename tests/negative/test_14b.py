"""Gate 14B runtime negative test suite (18 negative tests + retry/policy checks)."""

from __future__ import annotations

import copy
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from gateway.app import create_app
from gateway.audit import InMemoryAlertSink, InMemoryAuditSink
from gateway.config import BundleConfigError, load_bundle
from gateway.idempotency import IdempotencyStore
from gateway.identity import StaticTokenVerifier, TokenClaims

from tests.negative.mock_budget_store import MockBudgetStore
from tests.negative.mock_provider import (
    DEFAULT_ALIAS,
    DEFAULT_MISMATCHED_MODEL,
    DEFAULT_MODEL,
    MockProvider,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
TENANT_ID = "tenant-pilot"
AGENT_ID = "triage-assistant"
PROD_BUDGET_ACCOUNT = "ba-tenant-pilot-triage-prod"
PROD_DAILY_LIMIT = 50.0
PROD_MAX_PER_REQ = 0.05

BASE_NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)


def _make_claims(
    *,
    sub: str = "user-123",
    agent_id: str = AGENT_ID,
    tenant_id: str = TENANT_ID,
    scopes: list[str] | None = None,
    allowed_envs: list[str] | None = None,
    revoked: bool = False,
    expired: bool = False,
    claimed_env: str | None = None,
) -> TokenClaims:
    return TokenClaims(
        sub=sub,
        agent_id=agent_id,
        tenant_id=tenant_id,
        scopes=scopes if scopes is not None else ["infer:execute"],
        allowed_envs=allowed_envs if allowed_envs is not None else ["prod"],
        revoked=revoked,
        expired=expired,
        claimed_env=claimed_env,
    )


def _default_tokens() -> dict[str, TokenClaims]:
    return {
        "tok-prod": _make_claims(allowed_envs=["prod"]),
        "tok-eval": _make_claims(allowed_envs=["eval"]),
        "tok-both": _make_claims(allowed_envs=["prod", "eval"]),
        "tok-revoked": _make_claims(revoked=True),
        "tok-expired": _make_claims(expired=True),
        "tok-no-scope": _make_claims(scopes=["infer:read"]),
        "tok-spoof-eval": _make_claims(allowed_envs=["prod"], claimed_env="eval"),
        "tok-spoof-prod": _make_claims(allowed_envs=["eval"], claimed_env="prod"),
        "tok-spoof-prod-allowed-both": _make_claims(
            allowed_envs=["prod", "eval"], claimed_env="prod"
        ),
        "tok-spoof-eval-allowed-both": _make_claims(
            allowed_envs=["prod", "eval"], claimed_env="eval"
        ),
    }


def _make_harness(
    *,
    bundle: dict[str, Any] | None = None,
    provider: MockProvider | None = None,
    budget_store: MockBudgetStore | None = None,
    idempotency_store: IdempotencyStore | None = None,
    audit_sink: InMemoryAuditSink | None = None,
    alert_sink: InMemoryAlertSink | None = None,
    tokens: dict[str, TokenClaims] | None = None,
    endpoint_env: str = "prod",
    now_holder: list[datetime] | None = None,
    sleep_calls: list[float] | None = None,
) -> dict[str, Any]:
    b = bundle if bundle is not None else load_bundle(REPO_ROOT)
    prov = provider if provider is not None else MockProvider()
    b_store = budget_store if budget_store is not None else MockBudgetStore()
    clock = now_holder if now_holder is not None else [BASE_NOW]
    i_store = (
        idempotency_store
        if idempotency_store is not None
        else IdempotencyStore(now_fn=lambda: clock[0].timestamp())
    )
    au_sink = audit_sink if audit_sink is not None else InMemoryAuditSink()
    al_sink = alert_sink if alert_sink is not None else InMemoryAlertSink()
    verifier = StaticTokenVerifier(tokens if tokens is not None else _default_tokens())

    sleeps = sleep_calls if sleep_calls is not None else []

    def _record_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    app = create_app(
        bundle=b,
        provider=prov,
        token_verifier=verifier,
        budget_store=b_store,
        idempotency_store=i_store,
        audit_sink=au_sink,
        alert_sink=al_sink,
        endpoint_env=endpoint_env,
        now_fn=lambda: clock[0],
        sleep_fn=_record_sleep,
    )
    return {
        "client": TestClient(app),
        "bundle": b,
        "provider": prov,
        "budget_store": b_store,
        "idempotency_store": i_store,
        "audit_sink": au_sink,
        "alert_sink": al_sink,
        "clock": clock,
        "sleeps": sleeps,
    }


def _headers(
    token: str = "tok-prod",
    idempotency_key: str | None = "idem-001",
    **extra: str,
) -> dict[str, str]:
    h: dict[str, str] = {"Authorization": f"Bearer {token}"}
    if idempotency_key is not None:
        h["Idempotency-Key"] = idempotency_key
    h.update(extra)
    return h


def _copy_repo_bundle(tmp_path: Path) -> Path:
    for rel in ("gateway", "destinations", "prompts", "evals"):
        shutil.copytree(REPO_ROOT / rel, tmp_path / rel)
    return tmp_path


@pytest.fixture(scope="module")
def base_bundle() -> dict[str, Any]:
    return load_bundle(REPO_ROOT)


# ---------------------------------------------------------------------------
# Must-have blockers (1–10)
# ---------------------------------------------------------------------------


def test_01_agent_id_mismatch_returns_403_no_provider_call(base_bundle: dict[str, Any]) -> None:
    h = _make_harness(bundle=base_bundle)
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(**{"X-Agent-ID": "other-agent"}),
        json={"input": "Double charge on invoice."},
    )
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "agent_id_mismatch"
    assert h["provider"].call_count == 0


@pytest.mark.parametrize("override_value", ["1.0.0", "", "2.0.0"])
def test_02_prompt_version_header_forbidden_in_prod(
    base_bundle: dict[str, Any], override_value: str
) -> None:
    h = _make_harness(bundle=base_bundle, endpoint_env="prod")
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key=f"idem-pv-{override_value!r}", **{"X-Prompt-Version": override_value}),
        json={"input": "Cannot reset password."},
    )
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "prompt_version_override_forbidden"
    assert h["provider"].call_count == 0


def test_03_eval_token_rejected_in_prod(base_bundle: dict[str, Any]) -> None:
    h = _make_harness(bundle=base_bundle, endpoint_env="prod")
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(token="tok-eval"),
        json={"input": "Test request."},
    )
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "env_not_allowed"
    assert h["provider"].call_count == 0


@pytest.mark.parametrize("token", ["tok-revoked", "tok-expired"])
def test_04_revoked_or_expired_credential_returns_401_exact_code(
    base_bundle: dict[str, Any], token: str
) -> None:
    h = _make_harness(bundle=base_bundle)
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(token=token),
        json={"input": "Hello."},
    )
    assert resp.status_code == 401
    code = resp.json()["error_code"]
    assert code == "credential_revoked_or_expired"
    assert code != "key_revoked_or_expired"
    assert h["provider"].call_count == 0


def test_05a_expired_model_valid_until_in_past_returns_403(base_bundle: dict[str, Any]) -> None:
    # gemini-2.5-flash valid_until is 2028-12-31T00:00:00Z
    future_now = [datetime(2029, 1, 1, 0, 0, 1, tzinfo=timezone.utc)]
    h = _make_harness(bundle=base_bundle, now_holder=future_now)
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(),
        json={"input": "Billing question."},
    )
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "model_expired"
    assert h["provider"].call_count == 0


def test_05b_expired_model_status_expired_returns_403(base_bundle: dict[str, Any]) -> None:
    mutated = copy.deepcopy(base_bundle)
    for model in mutated["models"]["models"]:
        if model["model_id"] == DEFAULT_MODEL:
            model["status"] = "expired"
    h = _make_harness(bundle=mutated)
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(),
        json={"input": "Billing question."},
    )
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "model_expired"
    assert h["provider"].call_count == 0


def test_06_idempotency_key_conflict_returns_409_no_second_call(base_bundle: dict[str, Any]) -> None:
    h = _make_harness(bundle=base_bundle)
    first = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-conflict-1"),
        json={"input": "First payload."},
    )
    assert first.status_code == 200
    assert h["provider"].call_count == 1

    second = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-conflict-1"),
        json={"input": "Different payload."},
    )
    assert second.status_code == 409
    assert second.json()["error_code"] == "idempotency_conflict"
    assert h["provider"].call_count == 1


def test_07_idempotency_replay_returns_saved_response_and_header(base_bundle: dict[str, Any]) -> None:
    h = _make_harness(bundle=base_bundle)
    payload = {"input": "Duplicate charge."}
    first = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-replay-1"),
        json=payload,
    )
    assert first.status_code == 200
    assert "Idempotency-Replayed" not in first.headers
    assert h["provider"].call_count == 1

    second = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-replay-1"),
        json=payload,
    )
    assert second.status_code == 200
    assert second.headers.get("Idempotency-Replayed") == "true"
    assert second.json() == first.json()
    assert h["provider"].call_count == 1


def test_08_budget_store_unavailable_returns_503_zero_spend_and_alert(
    base_bundle: dict[str, Any],
) -> None:
    b_store = MockBudgetStore()
    b_store.set_unavailable(True)
    h = _make_harness(bundle=base_bundle, budget_store=b_store)

    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-budget-down"),
        json={"input": "Any input."},
    )
    assert resp.status_code == 503
    assert resp.json()["error_code"] == "budget_store_unavailable"
    assert h["provider"].call_count == 0
    assert b_store.spent(PROD_BUDGET_ACCOUNT) == 0.0
    assert b_store.frozen(PROD_BUDGET_ACCOUNT) == 0.0
    assert len(h["alert_sink"].by_name("budget_store_unavailable")) == 1


def test_09_timeout_after_send_freezes_budget_replays_504_and_archives_after_ttl(
    base_bundle: dict[str, Any],
) -> None:
    prov = MockProvider()
    prov.enqueue_timeout_after_send()
    b_store = MockBudgetStore()
    clock = [BASE_NOW]
    h = _make_harness(
        bundle=base_bundle,
        provider=prov,
        budget_store=b_store,
        now_holder=clock,
    )
    payload = {"input": "Request that times out after send."}

    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-timeout-1"),
        json=payload,
    )
    assert resp.status_code == 504
    body = resp.json()
    assert body["error_code"] == "outcome_unknown"
    res_id = body["reservation_id"]

    # Must NOT retry or fallback on post-send timeout.
    assert prov.call_count == 1

    # Reservation is frozen (deducted from available budget, NOT released).
    assert b_store.spent(PROD_BUDGET_ACCOUNT) == 0.0
    assert b_store.frozen(PROD_BUDGET_ACCOUNT) == pytest.approx(PROD_MAX_PER_REQ)
    assert b_store.released(PROD_BUDGET_ACCOUNT) == 0.0
    assert b_store.available(PROD_BUDGET_ACCOUNT, PROD_DAILY_LIMIT) == pytest.approx(
        PROD_DAILY_LIMIT - PROD_MAX_PER_REQ
    )
    with pytest.raises(ValueError):
        b_store.release(res_id)

    # Alert emitted.
    alerts = h["alert_sink"].by_name("outcome_unknown")
    assert len(alerts) == 1
    assert alerts[0]["reservation_id"] == res_id

    # Replay within 24h returns 504 with Idempotency-Replayed header and zero second provider call.
    replay = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-timeout-1"),
        json=payload,
    )
    assert replay.status_code == 504
    assert replay.headers.get("Idempotency-Replayed") == "true"
    assert replay.json()["error_code"] == "outcome_unknown"
    assert prov.call_count == 1

    # Advance past 24h TTL and trigger idempotency begin() to archive expired outcome_unknown.
    clock[0] = clock[0] + timedelta(hours=24, seconds=1)
    prov.enqueue_valid()
    after_ttl = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-timeout-1"),
        json=payload,
    )
    assert after_ttl.status_code == 200
    archive = h["idempotency_store"].get_expired_archive()
    assert len(archive) == 1
    assert archive[0].state == "frozen_expired_unreconciled"
    assert archive[0].expired_unreconciled is True
    assert archive[0].reservation_id == res_id


def test_10a_model_mismatch_returns_502_and_emits_alert(base_bundle: dict[str, Any]) -> None:
    prov = MockProvider()
    prov.enqueue_model_mismatch(DEFAULT_MISMATCHED_MODEL)
    h = _make_harness(bundle=base_bundle, provider=prov)

    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-mismatch-1"),
        json={"input": "Check model identity."},
    )
    assert resp.status_code == 502
    body = resp.json()
    assert body["error_code"] == "model_mismatch"
    assert body["provider_reported_model"] == DEFAULT_MISMATCHED_MODEL
    assert body["model"] == DEFAULT_MODEL
    alerts = h["alert_sink"].by_name("model_mismatch")
    assert len(alerts) == 1
    assert alerts[0]["provider_reported_model"] == DEFAULT_MISMATCHED_MODEL


def test_10b_approved_alias_succeeds(base_bundle: dict[str, Any]) -> None:
    prov = MockProvider()
    prov.enqueue_alias(DEFAULT_ALIAS)
    h = _make_harness(bundle=base_bundle, provider=prov)

    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-alias-1"),
        json={"input": "Check approved alias."},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["outcome"] == "valid"
    assert body["model"] == DEFAULT_MODEL
    assert body["provider_reported_model"] == DEFAULT_ALIAS
    assert h["alert_sink"].by_name("model_mismatch") == []


# ---------------------------------------------------------------------------
# Extended checks (11–18)
# ---------------------------------------------------------------------------


def test_11_missing_scope_returns_403_no_provider_call(base_bundle: dict[str, Any]) -> None:
    h = _make_harness(bundle=base_bundle)
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(token="tok-no-scope"),
        json={"input": "Unauthorized scope."},
    )
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "insufficient_scope"
    assert h["provider"].call_count == 0


@pytest.mark.parametrize(
    "endpoint_env,token,expected_status",
    [
        ("prod", "tok-spoof-eval", 200),
        ("eval", "tok-spoof-prod", 200),
        ("prod", "tok-spoof-prod", 403),
        ("eval", "tok-spoof-eval", 403),
    ],
)
def test_12_env_claim_spoofing_ignored_env_comes_from_endpoint(
    base_bundle: dict[str, Any],
    endpoint_env: str,
    token: str,
    expected_status: int,
) -> None:
    h = _make_harness(bundle=base_bundle, endpoint_env=endpoint_env)
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(token=token, idempotency_key=f"idem-spoof-{endpoint_env}-{token}"),  # gitleaks:allow
        json={"input": "Env spoofing attempt."},
    )
    assert resp.status_code == expected_status
    if expected_status == 200:
        assert resp.json()["env"] == endpoint_env
        assert len(h["audit_sink"].records) == 1
        assert h["audit_sink"].records[0]["env"] == endpoint_env
    else:
        assert resp.json()["error_code"] == "env_not_allowed"
        assert h["provider"].call_count == 0


@pytest.mark.parametrize("idem_header", [None, "", "   "])
def test_13_missing_or_blank_idempotency_key_returns_400(
    base_bundle: dict[str, Any], idem_header: str | None
) -> None:
    h = _make_harness(bundle=base_bundle)
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key=idem_header),
        json={"input": "No idempotency key."},
    )
    assert resp.status_code == 400
    assert resp.json()["error_code"] == "missing_idempotency_key"
    assert h["provider"].call_count == 0


def test_14a_budget_exceeded_daily_limit_returns_429_no_provider_call(
    base_bundle: dict[str, Any],
) -> None:
    mutated = copy.deepcopy(base_bundle)
    for ba in mutated["budgets"]["budgets"]:
        if ba["budget_account_id"] == PROD_BUDGET_ACCOUNT:
            ba["daily_limit_usd"] = 0.05
    h = _make_harness(bundle=mutated)

    first = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-budget-1"),
        json={"input": "First request fits daily limit."},
    )
    assert first.status_code == 200
    assert h["provider"].call_count == 1
    assert h["budget_store"].spent(PROD_BUDGET_ACCOUNT) > 0.0

    second = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-budget-2"),
        json={"input": "Second request exceeds daily limit."},
    )
    assert second.status_code == 429
    assert second.json()["error_code"] == "budget_exceeded"
    assert h["provider"].call_count == 1


def test_14b_budget_exceeded_max_per_request_returns_429_no_provider_call(
    base_bundle: dict[str, Any],
) -> None:
    b_store = MockBudgetStore()
    b_store.set_limits(max_per_request_usd=0.01)
    h = _make_harness(bundle=base_bundle, budget_store=b_store)

    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-budget-max-req"),
        json={"input": "Exceeds per-request limit."},
    )
    assert resp.status_code == 429
    assert resp.json()["error_code"] == "budget_exceeded"
    assert h["provider"].call_count == 0
    assert b_store.spent(PROD_BUDGET_ACCOUNT) == 0.0


def test_15_provider_auth_error_returns_502_alerts_and_releases_reservation(
    base_bundle: dict[str, Any],
) -> None:
    prov = MockProvider()
    prov.enqueue_auth_error("Invalid upstream API key")
    b_store = MockBudgetStore()
    h = _make_harness(bundle=base_bundle, provider=prov, budget_store=b_store)

    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-auth-fail"),
        json={"input": "Trigger provider auth error."},
    )
    assert resp.status_code == 502
    assert resp.json()["error_code"] == "provider_auth_failed"
    assert prov.call_count == 1

    alerts = h["alert_sink"].by_name("provider_auth_failed")
    assert len(alerts) == 1
    assert alerts[0]["error_code"] == "credential_revoked_or_expired"

    assert b_store.spent(PROD_BUDGET_ACCOUNT) == 0.0
    assert b_store.frozen(PROD_BUDGET_ACCOUNT) == 0.0
    assert b_store.released_count(PROD_BUDGET_ACCOUNT) == 1
    assert b_store.released(PROD_BUDGET_ACCOUNT) == pytest.approx(PROD_MAX_PER_REQ)


@pytest.mark.parametrize(
    "kind,expected_outcome",
    [
        ("invalid_json", "invalid_json"),
        ("schema_invalid", "schema_invalid"),
        ("truncated", "truncated"),
    ],
)
def test_16_provider_output_classification(
    base_bundle: dict[str, Any],
    kind: str,
    expected_outcome: str,
) -> None:
    prov = MockProvider()
    if kind == "invalid_json":
        prov.enqueue_invalid_json()
    elif kind == "schema_invalid":
        prov.enqueue_schema_invalid()
    else:
        prov.enqueue_truncated()

    h = _make_harness(bundle=base_bundle, provider=prov)
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key=f"idem-out-{kind}"),
        json={"input": f"Test output classification: {kind}."},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["outcome"] == expected_outcome
    assert body["data"] is None
    assert body["attempts_count"] == 1
    assert body["model"] == DEFAULT_MODEL
    assert body["cost_usd"] > 0.0


def test_17_atomic_bundle_fail_closed_rejections(tmp_path: Path) -> None:
    def _case_dir(name: str) -> Path:
        dest = tmp_path / name
        _copy_repo_bundle(dest)
        return dest

    # (a) gateway/agents.yaml present
    c1 = _case_dir("has_agents_yaml")
    (c1 / "gateway" / "agents.yaml").write_text("agents: []\n", encoding="utf-8")
    with pytest.raises(BundleConfigError, match="agents.yaml"):
        load_bundle(c1)

    # (b) contracts/ dir present
    c2 = _case_dir("has_contracts_dir")
    (c2 / "contracts").mkdir()
    with pytest.raises(BundleConfigError, match="contracts"):
        load_bundle(c2)

    # (c) fallback_destination_prod != null
    c3 = _case_dir("non_null_fallback")
    routes_path = c3 / "gateway" / "routes.yaml"
    routes_doc = yaml.safe_load(routes_path.read_text(encoding="utf-8"))
    routes_doc["fallback_destination_prod"] = "cloud_primary.gemini_api.eu.v1"
    routes_path.write_text(yaml.safe_dump(routes_doc), encoding="utf-8")
    with pytest.raises(BundleConfigError, match="fallback_destination_prod"):
        load_bundle(c3)

    # (d) replacement_notice in models.yaml
    c4 = _case_dir("has_replacement_notice")
    models_path = c4 / "gateway" / "models.yaml"
    models_doc = yaml.safe_load(models_path.read_text(encoding="utf-8"))
    models_doc["models"][0]["replacement_notice"] = "Migrate next quarter"
    models_path.write_text(yaml.safe_dump(models_doc), encoding="utf-8")
    with pytest.raises(BundleConfigError, match="replacement_notice"):
        load_bundle(c4)

    # (e) mismatched contract_hash in deployments.yaml
    c5 = _case_dir("bad_contract_hash")
    dep_path = c5 / "gateway" / "deployments.yaml"
    dep_doc = yaml.safe_load(dep_path.read_text(encoding="utf-8"))
    dep_doc["deployments"][0]["contract_hash"] = "0" * 64
    dep_path.write_text(yaml.safe_dump(dep_doc), encoding="utf-8")
    with pytest.raises(BundleConfigError, match="contract_hash"):
        load_bundle(c5)

    # (f) >1 active pricing version
    c6 = _case_dir("two_active_pricing")
    pricing_path = c6 / "gateway" / "pricing.yaml"
    pricing_doc = yaml.safe_load(pricing_path.read_text(encoding="utf-8"))
    dup = copy.deepcopy(pricing_doc["pricing_versions"][0])
    dup["pricing_version"] = "2026-Q4-v2"
    pricing_doc["pricing_versions"].append(dup)
    pricing_path.write_text(yaml.safe_dump(pricing_doc), encoding="utf-8")
    with pytest.raises(BundleConfigError, match="exactly 1 active pricing version"):
        load_bundle(c6)

    # (g) missing model pricing coverage
    c7 = _case_dir("missing_model_pricing")
    pricing_path = c7 / "gateway" / "pricing.yaml"
    pricing_doc = yaml.safe_load(pricing_path.read_text(encoding="utf-8"))
    del pricing_doc["pricing_versions"][0]["models"]["gemini-2.5-pro"]
    pricing_path.write_text(yaml.safe_dump(pricing_doc), encoding="utf-8")
    with pytest.raises(BundleConfigError, match="missing models"):
        load_bundle(c7)

    # (h) mutated prompt file SHA-256
    c8 = _case_dir("mutated_prompt")
    prompt_path = c8 / "prompts" / "triage-assistant" / "v1.0.0.prompt.md"
    prompt_path.write_text(
        prompt_path.read_text(encoding="utf-8") + "\nMUTATED\n",
        encoding="utf-8",
    )
    with pytest.raises(BundleConfigError, match="template_sha256"):
        load_bundle(c8)


def test_18_data_classification_enforcement_and_p0_audit_fields(
    base_bundle: dict[str, Any],
) -> None:
    h = _make_harness(bundle=base_bundle)

    # Exceeding destination.data_classification_max ("confidential") with "restricted" -> 403
    denied = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-class-denied"),
        json={"input": "Top secret doc.", "data_classification": "restricted"},
    )
    assert denied.status_code == 403
    assert denied.json()["error_code"] == "data_classification_exceeded"
    assert h["provider"].call_count == 0

    # Valid request emits P0 audit record with ALL 6 required fields
    allowed = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-class-ok"),
        json={"input": "Confidential ticket.", "data_classification": "confidential"},
    )
    assert allowed.status_code == 200
    assert len(h["audit_sink"].records) == 1
    audit = h["audit_sink"].records[0]
    required_fields = (
        "destination_id",
        "provider_product_id",
        "data_classification",
        "pii_policy_action",
        "region",
        "retention_policy",
    )
    for field in required_fields:
        assert field in audit
        assert audit[field] not in (None, "")
    assert audit["destination_id"] == "cloud_primary.gemini_api.eu.v1"
    assert audit["provider_product_id"] == "google.gemini_api.vertex_eu"
    assert audit["data_classification"] == "confidential"
    assert audit["pii_policy_action"] == "redact"
    assert audit["region"] == "europe-west4"
    assert audit["retention_policy"] == "zero_data_retention"


# ---------------------------------------------------------------------------
# Retry / policy checks (no real sleeping)
# ---------------------------------------------------------------------------


def test_19a_transient_error_honors_max_retries_and_retry_after_ms(
    base_bundle: dict[str, Any],
) -> None:
    # Manifest limits: max_retries=2, retry_after_honor=true
    prov = MockProvider()
    prov.enqueue_transient_error("429 rate limited", retry_after_ms=120)
    prov.enqueue_transient_error("503 overloaded", retry_after_ms=340)
    prov.enqueue_valid()

    sleeps: list[float] = []
    h = _make_harness(bundle=base_bundle, provider=prov, sleep_calls=sleeps)
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-retry-ok"),
        json={"input": "Transient errors then success."},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["outcome"] == "valid"
    assert body["attempts_count"] == 3
    assert prov.call_count == 3
    assert sleeps == pytest.approx([0.12, 0.34])


def test_19b_transient_error_exhausts_max_retries_and_releases_reservation(
    base_bundle: dict[str, Any],
) -> None:
    prov = MockProvider()
    prov.enqueue_transient_error("err1", retry_after_ms=50)
    prov.enqueue_transient_error("err2", retry_after_ms=50)
    prov.enqueue_transient_error("err3", retry_after_ms=50)
    prov.enqueue_valid()  # must NOT be reached (max_retries=2 -> 3 total attempts)

    sleeps: list[float] = []
    b_store = MockBudgetStore()
    h = _make_harness(
        bundle=base_bundle,
        provider=prov,
        budget_store=b_store,
        sleep_calls=sleeps,
    )
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-retry-exhaust"),
        json={"input": "All retries fail."},
    )
    assert resp.status_code == 503
    assert resp.json()["error_code"] == "provider_unavailable"
    assert prov.call_count == 3
    assert sleeps == pytest.approx([0.05, 0.05])
    assert b_store.spent(PROD_BUDGET_ACCOUNT) == 0.0
    assert b_store.frozen(PROD_BUDGET_ACCOUNT) == 0.0
    assert b_store.released_count(PROD_BUDGET_ACCOUNT) == 1


def test_19c_retry_after_exceeding_deadline_aborts_immediately(
    base_bundle: dict[str, Any],
) -> None:
    prov = MockProvider()
    prov.enqueue_transient_error("429 long wait", retry_after_ms=60_000)

    sleeps: list[float] = []
    h = _make_harness(bundle=base_bundle, provider=prov, sleep_calls=sleeps)
    resp = h["client"].post(
        "/v1/infer",
        headers=_headers(idempotency_key="idem-retry-deadline"),
        json={"input": "Retry-After exceeds deadline."},
    )
    assert resp.status_code == 503
    assert resp.json()["error_code"] == "provider_unavailable"
    assert prov.call_count == 1
    assert sleeps == []
