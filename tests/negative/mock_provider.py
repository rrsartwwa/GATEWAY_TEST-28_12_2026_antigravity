"""Controllable mock ProviderClient for Gate 14B negative tests."""

from __future__ import annotations

import json
from collections import deque
from typing import Any

from gateway.provider import (
    ProviderAuthError,
    ProviderResponse,
    ProviderTimeoutAfterSendError,
    ProviderTransientError,
)

DEFAULT_MODEL = "gemini-2.5-flash"
DEFAULT_ALIAS = "gemini-2.5-flash-001"
DEFAULT_MISMATCHED_MODEL = "gemini-2.5-pro-unapproved"

VALID_TRIAGE_PAYLOAD: dict[str, Any] = {
    "category": "billing",
    "priority": "medium",
    "summary": "Customer reports duplicate charge on latest monthly invoice.",
    "requires_escalation": False,
}

SCHEMA_INVALID_PAYLOAD: dict[str, Any] = {
    "category": "billing",
    "priority": "medium",
    "summary": "Valid length summary text for schema check.",
    "requires_escalation": False,
    "unexpected_field": "violates additionalProperties: false",
}


class MockProvider:
    """Scriptable mock implementing gateway.provider.ProviderClient."""

    def __init__(
        self,
        default_item: ProviderResponse | BaseException | None = None,
    ) -> None:
        self._queue: deque[ProviderResponse | BaseException] = deque()
        self._default_item: ProviderResponse | BaseException = (
            default_item if default_item is not None else self.build_valid_response()
        )
        self.call_count: int = 0
        self.calls: list[dict[str, Any]] = []

    @staticmethod
    def build_valid_response(
        *,
        payload: dict[str, Any] | None = None,
        provider_reported_model: str = DEFAULT_MODEL,
        input_tokens: int = 120,
        output_tokens: int = 40,
        finish_reason: str = "stop",
    ) -> ProviderResponse:
        return ProviderResponse(
            text=json.dumps(payload if payload is not None else VALID_TRIAGE_PAYLOAD),
            provider_reported_model=provider_reported_model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            finish_reason=finish_reason,
        )

    @staticmethod
    def build_invalid_json_response(
        *,
        text: str = "{not valid json",
        provider_reported_model: str = DEFAULT_MODEL,
        input_tokens: int = 100,
        output_tokens: int = 25,
    ) -> ProviderResponse:
        return ProviderResponse(
            text=text,
            provider_reported_model=provider_reported_model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            finish_reason="stop",
        )

    @staticmethod
    def build_schema_invalid_response(
        *,
        payload: dict[str, Any] | None = None,
        provider_reported_model: str = DEFAULT_MODEL,
        input_tokens: int = 110,
        output_tokens: int = 35,
    ) -> ProviderResponse:
        return ProviderResponse(
            text=json.dumps(payload if payload is not None else SCHEMA_INVALID_PAYLOAD),
            provider_reported_model=provider_reported_model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            finish_reason="stop",
        )

    @staticmethod
    def build_truncated_response(
        *,
        text: str = '{"category":"billing","summary":"Truncat',
        provider_reported_model: str = DEFAULT_MODEL,
        input_tokens: int = 150,
        output_tokens: int = 512,
    ) -> ProviderResponse:
        return ProviderResponse(
            text=text,
            provider_reported_model=provider_reported_model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            finish_reason="length",
        )

    def set_default(self, item: ProviderResponse | BaseException) -> MockProvider:
        self._default_item = item
        return self

    def enqueue(self, *items: ProviderResponse | BaseException) -> MockProvider:
        self._queue.extend(items)
        return self

    def enqueue_valid(
        self,
        *,
        payload: dict[str, Any] | None = None,
        provider_reported_model: str = DEFAULT_MODEL,
        input_tokens: int = 120,
        output_tokens: int = 40,
    ) -> MockProvider:
        return self.enqueue(
            self.build_valid_response(
                payload=payload,
                provider_reported_model=provider_reported_model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
            )
        )

    def enqueue_alias(
        self,
        alias: str = DEFAULT_ALIAS,
        *,
        input_tokens: int = 120,
        output_tokens: int = 40,
    ) -> MockProvider:
        return self.enqueue_valid(
            provider_reported_model=alias,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )

    def enqueue_model_mismatch(
        self,
        provider_reported_model: str = DEFAULT_MISMATCHED_MODEL,
        *,
        input_tokens: int = 120,
        output_tokens: int = 40,
    ) -> MockProvider:
        return self.enqueue_valid(
            provider_reported_model=provider_reported_model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )

    def enqueue_invalid_json(self, text: str = "{not valid json") -> MockProvider:
        return self.enqueue(self.build_invalid_json_response(text=text))

    def enqueue_schema_invalid(
        self,
        payload: dict[str, Any] | None = None,
    ) -> MockProvider:
        return self.enqueue(self.build_schema_invalid_response(payload=payload))

    def enqueue_truncated(self) -> MockProvider:
        return self.enqueue(self.build_truncated_response())

    def enqueue_timeout_after_send(
        self,
        message: str = "Timed out after sending request to provider",
    ) -> MockProvider:
        return self.enqueue(ProviderTimeoutAfterSendError(message))

    def enqueue_auth_error(
        self,
        message: str = "Provider credential revoked or expired",
    ) -> MockProvider:
        return self.enqueue(ProviderAuthError(message))

    def enqueue_transient_error(
        self,
        message: str = "Provider temporarily unavailable (429/503)",
        *,
        retry_after_ms: int | None = None,
    ) -> MockProvider:
        return self.enqueue(
            ProviderTransientError(message, retry_after_ms=retry_after_ms)
        )

    def reset(self) -> None:
        self._queue.clear()
        self.call_count = 0
        self.calls.clear()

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
        self.call_count += 1
        self.calls.append(
            {
                "model": model,
                "prompt": prompt,
                "input_text": input_text,
                "schema": schema,
                "temperature": temperature,
                "max_output_tokens": max_output_tokens,
                "destination": destination,
                "timeout_ms": timeout_ms,
            }
        )
        item = self._queue.popleft() if self._queue else self._default_item
        if isinstance(item, BaseException):
            raise item
        return item
