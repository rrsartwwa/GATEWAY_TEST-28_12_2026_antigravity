"""Production server factory wiring Gemini, SQLite WAL stores, HS256 JWT, and stdout JSON sinks."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from fastapi import FastAPI

from gateway.app import create_app
from gateway.config import load_bundle
from gateway.gemini_provider import GeminiProviderClient
from gateway.jwt_auth import HS256TokenVerifier
from gateway.metrics import MetricsRegistry
from gateway.stores_sqlite import SQLiteBudgetStore, SQLiteIdempotencyStore


class StdoutAuditSink:
    """Writes structured P0 audit records as single-line JSON to stdout."""

    def record(self, event: dict[str, Any]) -> None:
        print(json.dumps({"stream": "audit", **event}, ensure_ascii=False), file=sys.stdout, flush=True)


class StdoutAlertSink:
    """Writes structured P0 alerts as single-line JSON to stderr."""

    def emit(self, alert_name: str, payload: dict[str, Any]) -> None:
        print(
            json.dumps({"stream": "alert", "alert_name": alert_name, **payload}, ensure_ascii=False),
            file=sys.stderr,
            flush=True,
        )


def load_dotenv_file(path: str | Path = ".env") -> None:
    """Load simple KEY=VALUE lines from .env without overwriting existing environment variables."""
    env_path = Path(path)
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


def create_production_app(repo_root: str | Path | None = None) -> FastAPI:
    """Build the runnable FastAPI gateway app from repository config and environment variables."""
    root = Path(repo_root) if repo_root is not None else Path.cwd()
    load_dotenv_file(root / ".env")

    endpoint_env = os.environ.get("GATEWAY_ENV", "prod").strip() or "prod"
    jwt_secret = os.environ.get("GATEWAY_JWT_SECRET", "").strip()
    if not jwt_secret:
        raise RuntimeError("GATEWAY_JWT_SECRET must be set to start the production gateway")
    db_path = Path(os.environ.get("GATEWAY_DB_PATH", "data/gateway.db"))
    if not db_path.is_absolute():
        db_path = root / db_path

    bundle = load_bundle(root)
    budget_store = SQLiteBudgetStore(db_path)
    idempotency_store = SQLiteIdempotencyStore(db_path)
    token_verifier = HS256TokenVerifier(jwt_secret)
    provider = GeminiProviderClient()
    metrics = MetricsRegistry()

    app = create_app(
        bundle=bundle,
        provider=provider,
        token_verifier=token_verifier,
        budget_store=budget_store,
        idempotency_store=idempotency_store,
        audit_sink=StdoutAuditSink(),
        alert_sink=StdoutAlertSink(),
        endpoint_env=endpoint_env,
        metrics_registry=metrics,
    )
    return app


if __name__ == "__main__":
    import uvicorn

    load_dotenv_file()
    host = os.environ.get("GATEWAY_HOST", "127.0.0.1")
    port = int(os.environ.get("GATEWAY_PORT", "8000"))
    uvicorn.run(
        "gateway.server:create_production_app",
        host=host,
        port=port,
        factory=True,
    )
