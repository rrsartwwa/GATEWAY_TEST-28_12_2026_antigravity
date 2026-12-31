"""Thread-safe Prometheus text exposition metrics registry for P0 alerts and telemetry."""

from __future__ import annotations

import threading
from typing import Any, Mapping

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

_METRIC_META: dict[str, tuple[str, str]] = {
    "gateway_provider_auth_failed_total": (
        "counter",
        "Total provider authentication failures (credential_revoked_or_expired).",
    ),
    "gateway_budget_store_unavailable_total": (
        "counter",
        "Total fail-closed HTTP 503 budget store unavailability events.",
    ),
    "gateway_outcome_unknown_total": (
        "counter",
        "Total post-send timeouts transitioned to outcome_unknown.",
    ),
    "gateway_budget_frozen_reservations_count": (
        "gauge",
        "Current count of frozen budget reservations awaiting reconciliation.",
    ),
    "gateway_model_mismatch_total": (
        "counter",
        "Total provider responses whose modelVersion violated approved_models/approved_aliases.",
    ),
    "gateway_requests_total": (
        "counter",
        "Total /v1/infer requests partitioned by status code and outcome.",
    ),
    "gateway_cost_usd_total": (
        "counter",
        "Cumulative settled inference cost in USD.",
    ),
}


def _escape_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_escape_label_value(v)}"' for k, v in labels)
    return "{" + inner + "}"


class MetricsRegistry:
    """Minimal zero-dependency Prometheus registry supporting counters and gauges."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}

    def inc_counter(self, name: str, labels: Mapping[str, Any] | None = None, amount: float = 1.0) -> None:
        key = (name, tuple(sorted((k, str(v)) for k, v in (labels or {}).items())))
        with self._lock:
            self._counters[key] = self._counters.get(key, 0.0) + float(amount)

    def inc_gauge(self, name: str, labels: Mapping[str, Any] | None = None, amount: float = 1.0) -> None:
        key = (name, tuple(sorted((k, str(v)) for k, v in (labels or {}).items())))
        with self._lock:
            self._gauges[key] = self._gauges.get(key, 0.0) + float(amount)

    def set_gauge(self, name: str, labels: Mapping[str, Any] | None = None, value: float = 0.0) -> None:
        key = (name, tuple(sorted((k, str(v)) for k, v in (labels or {}).items())))
        with self._lock:
            self._gauges[key] = float(value)

    def get_counter(self, name: str, labels: Mapping[str, Any] | None = None) -> float:
        key = (name, tuple(sorted((k, str(v)) for k, v in (labels or {}).items())))
        with self._lock:
            return self._counters.get(key, 0.0)

    def get_gauge(self, name: str, labels: Mapping[str, Any] | None = None) -> float:
        key = (name, tuple(sorted((k, str(v)) for k, v in (labels or {}).items())))
        with self._lock:
            return self._gauges.get(key, 0.0)

    def render(self) -> str:
        lines: list[str] = []
        with self._lock:
            by_metric: dict[str, list[tuple[tuple[tuple[str, str], ...], float]]] = {}
            for (name, labels), val in self._counters.items():
                by_metric.setdefault(name, []).append((labels, val))
            for (name, labels), val in self._gauges.items():
                by_metric.setdefault(name, []).append((labels, val))

            for metric_name in sorted(_METRIC_META.keys() | by_metric.keys()):
                mtype, help_text = _METRIC_META.get(metric_name, ("untyped", ""))
                if help_text:
                    lines.append(f"# HELP {metric_name} {help_text}")
                lines.append(f"# TYPE {metric_name} {mtype}")
                for labels, val in sorted(by_metric.get(metric_name, [])):
                    formatted_val = int(val) if val.is_integer() and mtype in ("counter", "gauge") and metric_name != "gateway_cost_usd_total" else val
                    lines.append(f"{metric_name}{_format_labels(labels)} {formatted_val}")
        return "\n".join(lines) + "\n"


def sync_frozen_metrics(
    budget_store: Any,
    metrics: MetricsRegistry,
    bundle: Mapping[str, Any],
) -> None:
    """Hydrate/refresh gateway_budget_frozen_reservations_count from durable budget store."""
    deployments = bundle.get("deployments", {}).get("deployments", [])
    get_count = getattr(budget_store, "get_frozen_reservations_count", None)
    if not callable(get_count):
        return
    for dep in deployments:
        if dep.get("status") != "active":
            continue
        account_id = dep.get("budget_account_id")
        if not account_id:
            continue
        count = get_count(account_id)
        metrics.set_gauge(
            "gateway_budget_frozen_reservations_count",
            {
                "tenant_id": dep["tenant_id"],
                "agent_id": dep["agent_id"],
                "env": dep["env"],
            },
            value=float(count),
        )

