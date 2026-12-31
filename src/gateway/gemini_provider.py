"""Gemini API (generateContent) provider client adapter with frozen destination routing."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Mapping

import httpx

from gateway.provider import (
    ProviderAuthError,
    ProviderResponse,
    ProviderTimeoutAfterSendError,
    ProviderTransientError,
)

# Canonical frozen destination endpoints keyed by (provider_product_id, region).
# Production endpoints MUST come from the frozen destination YAML (or this canonical table),
# never from an unhashed environment variable.
_FROZEN_DESTINATION_ENDPOINTS: dict[tuple[str, str], str] = {
    ("google.gemini_api.vertex_eu", "europe-west4"): "https://europe-west4-aiplatform.googleapis.com/v1/publishers/google",
    ("google.gemini_api.vertex_eu", "europe-west1"): "https://europe-west1-aiplatform.googleapis.com/v1/publishers/google",
    ("google.gemini_api.vertex_eu", "europe-west3"): "https://europe-west3-aiplatform.googleapis.com/v1/publishers/google",
}
_AI_STUDIO_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"


def resolve_destination_base_url(
    destination: Mapping[str, Any],
    *,
    endpoint_env: str = "prod",
    env_override: str | None = None,
) -> str:
    """Resolve the upstream base URL from a frozen destination descriptor.

    In 'prod', any non-empty GEMINI_BASE_URL override is rejected fail-closed with
    RuntimeError so an unhashed .env variable cannot silently redirect EU traffic.
    """
    override = (env_override or "").strip()
    if endpoint_env == "prod" and override:
        raise RuntimeError(
            "GEMINI_BASE_URL override is forbidden in prod; "
            "endpoint must come from frozen destinations/*.yaml"
        )
    if endpoint_env != "prod" and override:
        return override.rstrip("/")

    explicit = destination.get("endpoint_base_url")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip().rstrip("/")

    provider_product_id = str(destination.get("provider_product_id", "")).strip()
    region = str(destination.get("region", "")).strip()
    if provider_product_id == "google.gemini_api.ai_studio":
        return _AI_STUDIO_BASE_URL
    frozen = _FROZEN_DESTINATION_ENDPOINTS.get((provider_product_id, region))
    if frozen is not None:
        return frozen

    raise ValueError(
        f"No canonical frozen endpoint configured for destination "
        f"({provider_product_id!r}, {region!r})"
    )


def _parse_retry_after_ms(value: str | None) -> int | None:
    if not value:
        return None
    raw = value.strip()
    try:
        seconds = float(raw)
        return max(0, int(round(seconds * 1000.0)))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta_s = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0, int(round(delta_s * 1000.0)))
    except (TypeError, ValueError):
        return None


def _map_finish_reason(raw: str | None) -> str:
    if not raw:
        return "stop"
    upper = raw.upper()
    if upper == "MAX_TOKENS":
        return "length"
    if upper == "STOP":
        return "stop"
    return raw.lower()


class GeminiProviderClient:
    """Async ProviderClient calling Gemini REST generateContent with structured JSON output."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        endpoint_env: str = "prod",
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._explicit_api_key = api_key
        self._explicit_base_url = base_url.rstrip("/") if isinstance(base_url, str) and base_url.strip() else None
        self._endpoint_env = endpoint_env
        self._http_client = http_client

    def _resolve_api_key(self) -> str:
        key = self._explicit_api_key if self._explicit_api_key is not None else os.environ.get("GEMINI_API_KEY", "")
        key = key.strip()
        if not key:
            raise ProviderAuthError("credential_revoked_or_expired")
        return key

    def _resolve_url(self, model: str, destination: Mapping[str, Any]) -> str:
        if self._explicit_base_url is not None:
            base = self._explicit_base_url
        else:
            base = resolve_destination_base_url(
                destination,
                endpoint_env=self._endpoint_env,
                env_override=os.environ.get("GEMINI_BASE_URL"),
            )
        return f"{base}/models/{model}:generateContent"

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
    ) -> ProviderResponse:
        api_key = self._resolve_api_key()
        url = self._resolve_url(model, destination)
        payload: dict[str, Any] = {
            "systemInstruction": {
                "parts": [{"text": prompt}],
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": input_text}],
                }
            ],
            "generationConfig": {
                "temperature": temperature,
                "maxOutputTokens": max_output_tokens,
                "responseMimeType": "application/json",
                "responseJsonSchema": schema,
            },
        }
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        }
        timeout_s = max(0.05, float(timeout_ms) / 1000.0)
        timeout = httpx.Timeout(timeout_s, connect=min(timeout_s, 10.0))

        owns_client = self._http_client is None
        client = self._http_client if self._http_client is not None else httpx.AsyncClient()
        try:
            response = await client.post(url, json=payload, headers=headers, timeout=timeout)
        except (httpx.ConnectTimeout, httpx.ConnectError) as exc:
            raise ProviderTransientError(f"Connection failed before send: {type(exc).__name__}") from exc
        except (httpx.ReadTimeout, httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteTimeout) as exc:
            raise ProviderTimeoutAfterSendError(
                f"Provider timeout or protocol error after send: {type(exc).__name__}"
            ) from exc
        finally:
            if owns_client:
                await client.aclose()

        if response.status_code in (401, 403):
            raise ProviderAuthError("credential_revoked_or_expired")
        if response.status_code in (429, 503):
            retry_after_ms = _parse_retry_after_ms(response.headers.get("retry-after"))
            raise ProviderTransientError(
                f"Provider transient HTTP {response.status_code}",
                retry_after_ms=retry_after_ms,
            )
        if response.status_code >= 500:
            raise ProviderTimeoutAfterSendError(
                f"Provider server error HTTP {response.status_code}"
            )
        if response.status_code >= 400:
            raise ProviderTransientError(f"Provider rejected request with HTTP {response.status_code}")

        try:
            data = response.json()
        except ValueError as exc:
            raise ProviderTimeoutAfterSendError("Invalid JSON envelope returned by provider") from exc

        candidates = data.get("candidates") or []
        first_candidate = candidates[0] if candidates else {}
        content = first_candidate.get("content") or {}
        parts = content.get("parts") or []
        text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        finish_reason = _map_finish_reason(first_candidate.get("finishReason"))

        # Fail-closed: if provider omits modelVersion, return "" so upstream model check rejects it.
        reported_model = data.get("modelVersion")
        provider_reported_model = str(reported_model) if isinstance(reported_model, str) else ""

        usage = data.get("usageMetadata") or {}
        input_tokens = int(usage.get("promptTokenCount") or 0)
        output_tokens = int(usage.get("candidatesTokenCount") or 0)

        return ProviderResponse(
            text=text,
            provider_reported_model=provider_reported_model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            finish_reason=finish_reason,
            attempts_count=1,
        )
