"""FastAPI application implementing the contract-locked P0 inference gateway."""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

import jsonschema
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from gateway.audit import (
    AlertSink,
    AuditSink,
    InMemoryAlertSink,
    InMemoryAuditSink,
    build_audit_record,
)
from gateway.metrics import MetricsRegistry, PROMETHEUS_CONTENT_TYPE, sync_frozen_metrics
from gateway.pii import PIIBlockedError, scan_and_apply_pii_policy
from gateway.budget import (
    BudgetExceededError,
    BudgetStore,
    BudgetStoreUnavailableError,
    InMemoryBudgetStore,
)
from gateway.config import (
    deployment_config_hash,
    get_active_pricing,
    get_budget_account,
    get_deployment,
    get_destination,
    get_manifest,
    get_model,
    get_prompt,
    get_schema,
)
from gateway.contract import canonical_json_bytes
from gateway.idempotency import (
    IdempotencyConflictError,
    IdempotencyInFlightError,
    IdempotencyStore,
)
from gateway.identity import (
    AuthorizationError,
    CredentialError,
    TokenVerifier,
    resolve,
)
from gateway.provider import (
    ModelMismatchError,
    ProviderAuthError,
    ProviderClient,
    ProviderTimeoutAfterSendError,
    ProviderTransientError,
    call_provider_with_policy,
)

logger = logging.getLogger(__name__)

CLASSIFICATION_RANKS: dict[str, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}


class InferRequest(BaseModel):
    input: str
    data_classification: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


def _parse_iso_utc(value: str) -> datetime:
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _now_utc(now_fn: Callable[[], Any] | None) -> datetime:
    if now_fn is None:
        return datetime.now(timezone.utc)
    value = now_fn()
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return datetime.fromtimestamp(float(value), tz=timezone.utc)


def _now_epoch(now_fn: Callable[[], Any] | None) -> float:
    if now_fn is None:
        return time.time()
    value = now_fn()
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return float(value)


def _compute_cost_usd(
    active_pricing: Mapping[str, Any],
    model_id: str,
    input_tokens: int,
    output_tokens: int,
) -> float:
    model_pricing = active_pricing["models"][model_id]
    return (
        (input_tokens / 1000.0) * float(model_pricing["input_per_1k_usd"])
        + (output_tokens / 1000.0) * float(model_pricing["output_per_1k_usd"])
    )


def _classify_output(text: str, finish_reason: str, schema: dict[str, Any]) -> tuple[str, Any]:
    if finish_reason == "length":
        return ("truncated", None)
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return ("invalid_json", None)
    try:
        jsonschema.validate(instance=parsed, schema=schema)
    except jsonschema.ValidationError:
        return ("schema_invalid", parsed)
    if isinstance(parsed, dict) and parsed.get("rejected") is True:
        return ("rejected", parsed)
    return ("valid", parsed)


def create_app(
    bundle: Mapping[str, Any],
    provider: ProviderClient,
    token_verifier: TokenVerifier,
    budget_store: BudgetStore | None = None,
    idempotency_store: IdempotencyStore | None = None,
    audit_sink: AuditSink | None = None,
    alert_sink: AlertSink | None = None,
    endpoint_env: str = "prod",
    now_fn: Callable[[], Any] | None = None,
    sleep_fn: Callable[[float], Any] | None = None,
    metrics_registry: MetricsRegistry | None = None,
) -> FastAPI:
    """Create the FastAPI gateway application wired to a validated bundle."""
    b_store: BudgetStore = budget_store if budget_store is not None else InMemoryBudgetStore()
    i_store: IdempotencyStore = (
        idempotency_store
        if idempotency_store is not None
        else IdempotencyStore(now_fn=lambda: _now_epoch(now_fn))
    )
    au_sink: AuditSink = audit_sink if audit_sink is not None else InMemoryAuditSink()
    al_sink: AlertSink = alert_sink if alert_sink is not None else InMemoryAlertSink()
    metrics: MetricsRegistry = metrics_registry if metrics_registry is not None else MetricsRegistry()
    config_hash = bundle.get("deployment_config_hash") or deployment_config_hash(dict(bundle))

    app = FastAPI(title="Hybrid AI Gateway", version="0.2.0")

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "env": endpoint_env,
            "deployment_config_hash": config_hash,
        }

    @app.get("/metrics")
    async def metrics_endpoint() -> PlainTextResponse:
        # Refresh frozen reservation gauges from the backing store on every scrape
        # so external CLI reconciliations are visible without restarting uvicorn.
        # Fail-soft on scrape so budget_store_unavailable remains observable during DB outages.
        try:
            sync_frozen_metrics(b_store, metrics, bundle)
        except Exception as exc:
            logger.warning("Failed to sync frozen reservation metrics during /metrics scrape: %s", exc)
        return PlainTextResponse(metrics.render(), media_type=PROMETHEUS_CONTENT_TYPE)

    @app.post("/v1/infer")
    async def infer(request: Request, body: InferRequest) -> JSONResponse:
        started = time.monotonic()
        request_id = f"req-{uuid.uuid4().hex}"
        headers = dict(request.headers)

        # 1. Authenticate and authorize caller.
        auth_header = request.headers.get("authorization", "")
        try:
            identity = resolve(
                token=auth_header,
                headers=headers,
                endpoint_env=endpoint_env,
                bundle=bundle,
                verifier=token_verifier,
            )
        except CredentialError as exc:
            return JSONResponse(
                status_code=401,
                content={"error_code": exc.code, "detail": exc.detail, "request_id": request_id},
            )
        except AuthorizationError as exc:
            return JSONResponse(
                status_code=403,
                content={"error_code": exc.code, "detail": exc.detail, "request_id": request_id},
            )

        # 2. Forbid X-Prompt-Version in prod (any value, including matching or empty).
        if endpoint_env == "prod" and "x-prompt-version" in request.headers:
            return JSONResponse(
                status_code=403,
                content={
                    "error_code": "prompt_version_override_forbidden",
                    "detail": "X-Prompt-Version header is forbidden in prod",
                    "request_id": request_id,
                },
            )

        # 3. Require non-empty Idempotency-Key header.
        idempotency_key = request.headers.get("idempotency-key", "").strip()
        if not idempotency_key:
            return JSONResponse(
                status_code=400,
                content={
                    "error_code": "missing_idempotency_key",
                    "detail": "Idempotency-Key header is required",
                    "request_id": request_id,
                },
            )

        # 4. Load deployment, manifest, destination, model, pricing, budget account, schema.
        deployment = get_deployment(bundle, identity.tenant_id, identity.agent_id, endpoint_env)
        if deployment is None:
            return JSONResponse(
                status_code=403,
                content={
                    "error_code": "contract_not_found",
                    "detail": "Active deployment not found",
                    "request_id": request_id,
                },
            )
        manifest = get_manifest(bundle, identity.manifest_ref)
        destination = get_destination(bundle, deployment["destination_id"])
        model_policy = manifest["model_policy"] if manifest else {}
        selected_model = model_policy.get("model")
        model = get_model(bundle, selected_model) if selected_model else None
        active_pricing = get_active_pricing(bundle)
        budget_account = get_budget_account(bundle, identity.budget_account_id)
        prompt_section = manifest.get("prompt", {}) if manifest else {}
        schema = get_schema(bundle, prompt_section.get("output_schema_ref", ""))
        prompt_text = get_prompt(bundle, prompt_section.get("template_ref", ""))
        if (
            manifest is None
            or destination is None
            or model is None
            or budget_account is None
            or schema is None
            or prompt_text is None
        ):
            return JSONResponse(
                status_code=500,
                content={
                    "error_code": "bundle_lookup_failed",
                    "detail": "Required deployment artifact missing from bundle",
                    "request_id": request_id,
                },
            )

        # 5. Check model expiration against UTC now.
        now_dt = _now_utc(now_fn)
        valid_until = _parse_iso_utc(model["valid_until"])
        if model.get("status") == "expired" or now_dt > valid_until:
            return JSONResponse(
                status_code=403,
                content={
                    "error_code": "model_expired",
                    "detail": f"Model {selected_model!r} is expired",
                    "request_id": request_id,
                },
            )

        # 6. Check data classification against destination maximum.
        data_policy = manifest.get("data_policy", {})
        effective_classification = (
            body.data_classification
            if body.data_classification is not None
            else data_policy.get("data_classification", "")
        )
        max_classification = destination.get("data_classification_max", "")
        eff_rank = CLASSIFICATION_RANKS.get(effective_classification)
        max_rank = CLASSIFICATION_RANKS.get(max_classification)
        if eff_rank is None or max_rank is None or eff_rank > max_rank:
            return JSONResponse(
                status_code=403,
                content={
                    "error_code": "data_classification_exceeded",
                    "detail": (
                        f"Classification {effective_classification!r} exceeds "
                        f"destination max {max_classification!r}"
                    ),
                    "request_id": request_id,
                },
            )

        def emit_audit(
            *,
            status_code: int,
            outcome: str,
            error_code: str | None,
            provider_reported_model: str | None = None,
            attempts_count: int = 0,
            input_tokens: int = 0,
            output_tokens: int = 0,
            cost_usd: float = 0.0,
        ) -> None:
            metrics.inc_counter(
                "gateway_requests_total",
                {
                    "tenant_id": identity.tenant_id,
                    "agent_id": identity.agent_id,
                    "env": endpoint_env,
                    "status_code": status_code,
                    "outcome": outcome,
                },
            )
            if cost_usd > 0.0:
                metrics.inc_counter(
                    "gateway_cost_usd_total",
                    {
                        "tenant_id": identity.tenant_id,
                        "agent_id": identity.agent_id,
                        "env": endpoint_env,
                        "model": selected_model,
                    },
                    amount=cost_usd,
                )
            latency_ms = round((time.monotonic() - started) * 1000.0, 3)
            au_sink.record(
                build_audit_record(
                    request_id=request_id,
                    tenant_id=identity.tenant_id,
                    agent_id=identity.agent_id,
                    env=endpoint_env,
                    subject=identity.subject,
                    contract_hash=identity.active_contract_hash,
                    idempotency_key=idempotency_key,
                    destination_id=destination.get("destination_id"),
                    provider_product_id=destination.get("provider_product_id"),
                    data_classification=effective_classification,
                    pii_policy_action=data_policy.get("pii_policy_action"),
                    region=destination.get("region"),
                    retention_policy=destination.get("retention_policy"),
                    selected_model=selected_model,
                    provider_reported_model=provider_reported_model,
                    attempts_count=attempts_count,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cost_usd=cost_usd,
                    status=status_code,
                    outcome=outcome,
                    error_code=error_code,
                    latency_ms=latency_ms,
                    timestamp=now_dt.isoformat(),
                )
            )

        # 6b. Apply deterministic PII policy BEFORE hashing, idempotency, or provider call.
        pii_action = str(data_policy.get("pii_policy_action", "redact"))
        try:
            effective_input, _detected_pii = scan_and_apply_pii_policy(body.input, pii_action)
        except PIIBlockedError as exc:
            emit_audit(
                status_code=422,
                outcome="pii_blocked",
                error_code="pii_blocked",
            )
            return JSONResponse(
                status_code=422,
                content={
                    "error_code": "pii_blocked",
                    "detail": str(exc),
                    "detected_types": exc.detected_types,
                    "request_id": request_id,
                },
            )
        except ValueError as exc:
            emit_audit(
                status_code=500,
                outcome="pii_policy_error",
                error_code="invalid_pii_policy",
            )
            return JSONResponse(
                status_code=500,
                content={
                    "error_code": "invalid_pii_policy",
                    "detail": str(exc),
                    "request_id": request_id,
                },
            )

        # 7. Idempotency check (one-way SHA-256 over raw input so different raw PII
        # values with the same Idempotency-Key return 409 Conflict; raw text is never stored).
        payload_hash = hashlib.sha256(
            canonical_json_bytes(
                {
                    "input": body.input,
                    "data_classification": effective_classification,
                    "metadata": body.metadata,
                    "contract_hash": identity.active_contract_hash,
                }
            )
        ).hexdigest()
        composite_key = (
            identity.tenant_id,
            identity.agent_id,
            endpoint_env,
            "/v1/infer",
            idempotency_key,
        )
        try:
            idem_status, idem_record = i_store.begin(composite_key, payload_hash)
        except IdempotencyConflictError:
            return JSONResponse(
                status_code=409,
                content={
                    "error_code": "idempotency_conflict",
                    "detail": "Idempotency-Key reused with different payload",
                    "request_id": request_id,
                },
            )
        except IdempotencyInFlightError:
            return JSONResponse(
                status_code=409,
                content={
                    "error_code": "idempotency_in_flight",
                    "detail": "Request with this Idempotency-Key is already in flight",
                    "request_id": request_id,
                },
            )

        if idem_status == "replay":
            return JSONResponse(
                status_code=idem_record.status_code or 200,
                content=idem_record.response_body or {},
                headers={"Idempotency-Replayed": "true"},
            )
        if idem_status == "outcome_unknown":
            replay_body = dict(idem_record.response_body or {})
            replay_body.setdefault("error_code", "outcome_unknown")
            return JSONResponse(
                status_code=504,
                content=replay_body,
                headers={"Idempotency-Replayed": "true"},
            )

        # 8. Reserve budget BEFORE calling provider.
        max_per_req = float(budget_account["max_cost_usd_per_request"])
        try:
            reservation = b_store.reserve(
                account_id=identity.budget_account_id,
                amount_usd=max_per_req,
                daily_limit_usd=float(budget_account["daily_limit_usd"]),
                monthly_limit_usd=float(budget_account["monthly_limit_usd"]),
                max_per_request_usd=max_per_req,
            )
        except BudgetStoreUnavailableError as exc:
            err_body = {
                "error_code": "budget_store_unavailable",
                "detail": str(exc),
                "request_id": request_id,
            }
            i_store.fail_before_provider(composite_key, 503, err_body)
            al_sink.emit(
                "budget_store_unavailable",
                {
                    "operation": "reserve",
                    "env": endpoint_env,
                    "tenant_id": identity.tenant_id,
                    "agent_id": identity.agent_id,
                    "budget_account_id": identity.budget_account_id,
                    "request_id": request_id,
                },
            )
            metrics.inc_counter(
                "gateway_budget_store_unavailable_total",
                {"operation": "reserve", "env": endpoint_env},
            )
            emit_audit(
                status_code=503,
                outcome="failed_before_provider",
                error_code="budget_store_unavailable",
            )
            return JSONResponse(status_code=503, content=err_body)
        except BudgetExceededError as exc:
            err_body = {
                "error_code": "budget_exceeded",
                "detail": str(exc),
                "request_id": request_id,
            }
            i_store.fail_before_provider(composite_key, 429, err_body)
            emit_audit(
                status_code=429,
                outcome="failed_before_provider",
                error_code="budget_exceeded",
            )
            return JSONResponse(status_code=429, content=err_body)

        # 9. Call provider with policy enforcement.
        alert_context = {
            "request_id": request_id,
            "tenant_id": identity.tenant_id,
            "agent_id": identity.agent_id,
            "env": endpoint_env,
        }
        try:
            provider_resp = await call_provider_with_policy(
                provider=provider,
                model=selected_model,
                approved_aliases=model.get("approved_aliases", []),
                prompt=prompt_text,
                input_text=effective_input,
                schema=schema,
                temperature=float(model_policy.get("temperature", 0.0)),
                max_output_tokens=int(model_policy.get("max_output_tokens", 512)),
                destination=destination,
                limits=manifest.get("limits", {}),
                sleep_fn=sleep_fn,
                alert_sink=al_sink,
                alert_context=alert_context,
            )
        except ProviderTimeoutAfterSendError as exc:
            b_store.freeze(reservation.reservation_id)
            err_body = {
                "error_code": "outcome_unknown",
                "detail": str(exc) or "Provider timeout after send",
                "request_id": request_id,
                "reservation_id": reservation.reservation_id,
            }
            i_store.mark_outcome_unknown(
                composite_key, 504, err_body, reservation.reservation_id
            )
            al_sink.emit(
                "outcome_unknown",
                {
                    **alert_context,
                    "destination_id": destination.get("destination_id"),
                    "reservation_id": reservation.reservation_id,
                    "idempotency_key": idempotency_key,
                    "attempts_count": exc.attempts_count,
                },
            )
            metrics.inc_counter(
                "gateway_outcome_unknown_total",
                {
                    "tenant_id": identity.tenant_id,
                    "agent_id": identity.agent_id,
                    "env": endpoint_env,
                },
            )
            metrics.inc_gauge(
                "gateway_budget_frozen_reservations_count",
                {
                    "tenant_id": identity.tenant_id,
                    "agent_id": identity.agent_id,
                    "env": endpoint_env,
                },
            )
            emit_audit(
                status_code=504,
                outcome="outcome_unknown",
                error_code="outcome_unknown",
                attempts_count=exc.attempts_count,
            )
            return JSONResponse(status_code=504, content=err_body)
        except ProviderAuthError as exc:
            b_store.release(reservation.reservation_id)
            err_body = {
                "error_code": "provider_auth_failed",
                "detail": str(exc) or "Provider authentication failed",
                "request_id": request_id,
            }
            i_store.fail_before_provider(composite_key, 502, err_body)
            metrics.inc_counter(
                "gateway_provider_auth_failed_total",
                {
                    "error_code": "credential_revoked_or_expired",
                    "destination_id": destination.get("destination_id", ""),
                    "provider_product_id": destination.get("provider_product_id", ""),
                },
            )
            emit_audit(
                status_code=502,
                outcome="failed_before_provider",
                error_code="provider_auth_failed",
                attempts_count=exc.attempts_count,
            )
            return JSONResponse(status_code=502, content=err_body)
        except ModelMismatchError as exc:
            in_tok = exc.response.input_tokens if exc.response is not None else 0
            out_tok = exc.response.output_tokens if exc.response is not None else 0
            cost_usd = _compute_cost_usd(active_pricing, selected_model, in_tok, out_tok)
            b_store.settle(reservation.reservation_id, cost_usd)
            err_body = {
                "error_code": "model_mismatch",
                "detail": str(exc),
                "request_id": request_id,
                "model": selected_model,
                "provider_reported_model": exc.provider_reported_model,
                "attempts_count": exc.attempts_count,
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "cost_usd": cost_usd,
            }
            i_store.complete(composite_key, 502, err_body)
            metrics.inc_counter(
                "gateway_model_mismatch_total",
                {
                    "destination_id": destination.get("destination_id", ""),
                    "requested_model": selected_model,
                    "tenant_id": identity.tenant_id,
                    "agent_id": identity.agent_id,
                    "env": endpoint_env,
                },
            )
            emit_audit(
                status_code=502,
                outcome="model_mismatch",
                error_code="model_mismatch",
                provider_reported_model=exc.provider_reported_model,
                attempts_count=exc.attempts_count,
                input_tokens=in_tok,
                output_tokens=out_tok,
                cost_usd=cost_usd,
            )
            return JSONResponse(status_code=502, content=err_body)
        except ProviderTransientError as exc:
            b_store.release(reservation.reservation_id)
            err_body = {
                "error_code": "provider_unavailable",
                "detail": str(exc) or "Provider temporarily unavailable",
                "request_id": request_id,
            }
            i_store.fail_before_provider(composite_key, 503, err_body)
            emit_audit(
                status_code=503,
                outcome="failed_before_provider",
                error_code="provider_unavailable",
                attempts_count=exc.attempts_count,
            )
            return JSONResponse(status_code=503, content=err_body)

        # 10. Classify provider output.
        outcome, parsed_data = _classify_output(
            provider_resp.text, provider_resp.finish_reason, schema
        )

        # 11. Compute cost and settle reservation.
        cost_usd = _compute_cost_usd(
            active_pricing,
            selected_model,
            provider_resp.input_tokens,
            provider_resp.output_tokens,
        )
        b_store.settle(reservation.reservation_id, cost_usd)

        # 12. Build response body.
        response_body: dict[str, Any] = {
            "request_id": request_id,
            "outcome": outcome,
            "data": parsed_data if outcome in ("valid", "rejected") else None,
            "raw_text": provider_resp.text,
            "model": selected_model,
            "provider_reported_model": provider_resp.provider_reported_model,
            "attempts_count": provider_resp.attempts_count,
            "input_tokens": provider_resp.input_tokens,
            "output_tokens": provider_resp.output_tokens,
            "cost_usd": cost_usd,
            "contract_hash": identity.active_contract_hash,
            "destination_id": destination.get("destination_id"),
            "env": endpoint_env,
        }

        # 13. Persist completed idempotency record and emit P0 audit record.
        i_store.complete(composite_key, 200, response_body)
        emit_audit(
            status_code=200,
            outcome=outcome,
            error_code=None,
            provider_reported_model=provider_resp.provider_reported_model,
            attempts_count=provider_resp.attempts_count,
            input_tokens=provider_resp.input_tokens,
            output_tokens=provider_resp.output_tokens,
            cost_usd=cost_usd,
        )

        # 14. Return HTTP 200.
        return JSONResponse(status_code=200, content=response_body)

    return app
