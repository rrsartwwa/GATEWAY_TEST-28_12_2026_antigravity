"""Structured P0 audit record builder and in-memory alert/audit sinks."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Protocol


class AlertSink(Protocol):
    def emit(self, alert_name: str, payload: dict[str, Any]) -> None: ...


class AuditSink(Protocol):
    def record(self, event: dict[str, Any]) -> None: ...


class InMemoryAlertSink:
    """In-memory sink capturing structured gateway alerts."""

    def __init__(self) -> None:
        self.alerts: list[dict[str, Any]] = []

    def emit(self, alert_name: str, payload: dict[str, Any]) -> None:
        self.alerts.append({"alert_name": alert_name, **dict(payload)})

    def by_name(self, alert_name: str) -> list[dict[str, Any]]:
        return [a for a in self.alerts if a.get("alert_name") == alert_name]


class InMemoryAuditSink:
    """In-memory sink capturing structured P0 audit events."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def record(self, event: dict[str, Any]) -> None:
        self.records.append(dict(event))


def build_audit_record(
    *,
    request_id: str,
    tenant_id: str,
    agent_id: str,
    env: str,
    subject: str,
    contract_hash: str,
    idempotency_key: str,
    destination_id: str | None,
    provider_product_id: str | None,
    data_classification: str | None,
    pii_policy_action: str | None,
    region: str | None,
    retention_policy: str | None,
    selected_model: str | None,
    provider_reported_model: str | None,
    attempts_count: int,
    input_tokens: int,
    output_tokens: int,
    cost_usd: float,
    status: int,
    outcome: str,
    error_code: str | None,
    latency_ms: float,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Build a P0 audit record with all required compliance and telemetry fields."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    return {
        "timestamp": ts,
        "request_id": request_id,
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "env": env,
        "subject": subject,
        "contract_hash": contract_hash,
        "idempotency_key": idempotency_key,
        "destination_id": destination_id,
        "provider_product_id": provider_product_id,
        "data_classification": data_classification,
        "pii_policy_action": pii_policy_action,
        "region": region,
        "retention_policy": retention_policy,
        "selected_model": selected_model,
        "provider_reported_model": provider_reported_model,
        "attempts_count": attempts_count,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cost_usd": cost_usd,
        "status": status,
        "outcome": outcome,
        "error_code": error_code,
        "latency_ms": latency_ms,
    }
