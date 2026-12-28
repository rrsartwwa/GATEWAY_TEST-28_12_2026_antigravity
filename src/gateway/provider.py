"""Provider client protocol, error taxonomy, and retry/deadline policy wrapper."""

from __future__ import annotations

import asyncio
import inspect
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol, Sequence

from gateway.audit import AlertSink


@dataclass
class ProviderResponse:
    text: str
    provider_reported_model: str
    input_tokens: int
    output_tokens: int
    finish_reason: str = "stop"
    attempts_count: int = 1


class ProviderError(Exception):
    """Base error for provider invocation failures."""

    def __init__(self, message: str = "", *, attempts_count: int = 1) -> None:
        super().__init__(message)
        self.message = message
        self.attempts_count = attempts_count


class ProviderTimeoutAfterSendError(ProviderError):
    """Raised when a timeout occurs after the request may have reached the provider."""


class ProviderAuthError(ProviderError):
    """Raised when provider credentials fail authentication."""


class ProviderTransientError(ProviderError):
    """Raised for explicitly retryable transient failures (e.g. 429/503 before send)."""

    def __init__(
        self,
        message: str = "",
        *,
        retry_after_ms: int | None = None,
        attempts_count: int = 1,
    ) -> None:
        super().__init__(message, attempts_count=attempts_count)
        self.retry_after_ms = retry_after_ms


class ModelMismatchError(ProviderError):
    """Raised when provider_reported_model is not the requested model or an approved alias."""

    def __init__(
        self,
        message: str,
        *,
        requested_model: str,
        provider_reported_model: str,
        response: ProviderResponse | None = None,
        attempts_count: int = 1,
    ) -> None:
        super().__init__(message, attempts_count=attempts_count)
        self.requested_model = requested_model
        self.provider_reported_model = provider_reported_model
        self.response = response


class ProviderClient(Protocol):
    async def generate(
        self,
        model: str,
        prompt: str,
        input_text: str,
        schema: dict[str, Any],
        temperature: float,
        max_output_tokens: int,
        destination: dict[str, Any],
        timeout_ms: int,
    ) -> ProviderResponse: ...


async def _sleep(seconds: float, sleep_fn: Callable[[float], Any] | None) -> None:
    if sleep_fn is None:
        await asyncio.sleep(seconds)
        return
    result = sleep_fn(seconds)
    if inspect.isawaitable(result):
        await result


async def call_provider_with_policy(
    *,
    provider: ProviderClient,
    model: str,
    approved_aliases: Sequence[str],
    prompt: str,
    input_text: str,
    schema: dict[str, Any],
    temperature: float,
    max_output_tokens: int,
    destination: dict[str, Any],
    limits: Mapping[str, Any],
    sleep_fn: Callable[[float], Any] | None = None,
    clock_fn: Callable[[], float] | None = None,
    alert_sink: AlertSink | None = None,
    alert_context: Mapping[str, Any] | None = None,
) -> ProviderResponse:
    """Invoke provider under deadline, retry, backoff, Retry-After, and model-identity checks."""
    max_total_deadline_ms = int(limits.get("max_total_deadline_ms", 15000))
    max_retries = int(limits.get("max_retries", 0))
    backoff_base_ms = float(limits.get("backoff_base_ms", 250))
    backoff_max_ms = float(limits.get("backoff_max_ms", 2000))
    retry_after_honor = bool(limits.get("retry_after_honor", True))

    clock = clock_fn or time.monotonic
    start_s = float(clock())
    deadline_s = start_s + (max_total_deadline_ms / 1000.0)
    allowed_models = {model} | set(approved_aliases)
    ctx = dict(alert_context) if alert_context else {}

    attempts = 0
    for attempt in range(max_retries + 1):
        remaining_ms = int((deadline_s - float(clock())) * 1000.0)
        if remaining_ms <= 0:
            raise ProviderTransientError(
                "Total deadline exceeded before provider attempt",
                attempts_count=attempts,
            )

        attempts += 1
        try:
            response = await provider.generate(
                model=model,
                prompt=prompt,
                input_text=input_text,
                schema=schema,
                temperature=temperature,
                max_output_tokens=max_output_tokens,
                destination=destination,
                timeout_ms=remaining_ms,
            )
        except ProviderTimeoutAfterSendError as exc:
            exc.attempts_count = attempts
            raise
        except ProviderAuthError as exc:
            exc.attempts_count = attempts
            if alert_sink is not None:
                alert_sink.emit(
                    "provider_auth_failed",
                    {
                        **ctx,
                        "destination_id": destination.get("destination_id"),
                        "provider_product_id": destination.get("provider_product_id"),
                        "error_code": "credential_revoked_or_expired",
                        "detail": str(exc),
                        "attempts_count": attempts,
                    },
                )
            raise
        except ProviderTransientError as exc:
            exc.attempts_count = attempts
            if attempt >= max_retries:
                raise
            exp_delay_ms = min(backoff_max_ms, backoff_base_ms * (2**attempt))
            if retry_after_honor and exc.retry_after_ms is not None:
                delay_ms = max(0.0, float(exc.retry_after_ms))
            else:
                delay_ms = exp_delay_ms
            remaining_after_ms = (deadline_s - float(clock())) * 1000.0
            if remaining_after_ms <= delay_ms or remaining_after_ms <= 0:
                raise ProviderTransientError(
                    "Insufficient deadline remaining for retry backoff",
                    retry_after_ms=exc.retry_after_ms,
                    attempts_count=attempts,
                ) from exc
            await _sleep(delay_ms / 1000.0, sleep_fn)
            continue

        response.attempts_count = attempts
        if response.provider_reported_model not in allowed_models:
            if alert_sink is not None:
                alert_sink.emit(
                    "model_mismatch",
                    {
                        **ctx,
                        "destination_id": destination.get("destination_id"),
                        "requested_model": model,
                        "provider_reported_model": response.provider_reported_model,
                        "approved_aliases": list(approved_aliases),
                        "attempts_count": attempts,
                    },
                )
            raise ModelMismatchError(
                f"Provider reported model {response.provider_reported_model!r} "
                f"not in allowed set {sorted(allowed_models)}",
                requested_model=model,
                provider_reported_model=response.provider_reported_model,
                response=response,
                attempts_count=attempts,
            )
        return response

    raise ProviderTransientError("Exhausted provider retry attempts", attempts_count=attempts)
