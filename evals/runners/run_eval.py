"""CLI evaluation runner for the contract-locked hybrid AI gateway."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import httpx
import yaml

_repo_src = str(Path(__file__).resolve().parents[2] / "src")
if Path(_repo_src).is_dir() and _repo_src not in sys.path:
    sys.path.insert(0, _repo_src)
_loaded_gw = sys.modules.get("gateway")
if _loaded_gw is not None and getattr(_loaded_gw, "__file__", None) is None:
    del sys.modules["gateway"]

from evals.runners.dataset_loader import load_dataset
from evals.runners.stats import evaluate_gate
from gateway.app import create_app
from gateway.audit import InMemoryAlertSink, InMemoryAuditSink
from gateway.budget import InMemoryBudgetStore
from gateway.config import load_bundle
from gateway.idempotency import IdempotencyStore
from gateway.identity import StaticTokenVerifier, TokenClaims
from gateway.provider import ProviderResponse

OUTCOME_BUCKETS: tuple[str, ...] = (
    "valid",
    "invalid_json",
    "schema_invalid",
    "truncated",
    "rejected",
)

_DEFAULT_EVAL_TOKEN = "eval-runner-static-token"


def _infer_repo_root(manifest_path: Path) -> Path:
    resolved = manifest_path.resolve()
    for parent in resolved.parents:
        if (parent / "pyproject.toml").is_file() or (parent / ".git").exists():
            return parent
    return resolved.parents[2] if len(resolved.parents) >= 3 else resolved.parent


def _build_summary(category: str, priority: str, record_id: str) -> str:
    text = f"Triaged {record_id}: {category} issue with {priority} priority requiring review."
    if len(text) < 10:
        return "Triaged request requiring standard review."
    return text[:300]


class EvalMockProvider:
    """Deterministic mock provider exercising realistic valid and failure outcome buckets.

    For a 240-sample dataset, produces ~92% schema-valid outputs matching expected
    category/priority, plus a small deterministic mix of invalid_json, schema_invalid,
    and truncated responses so all non-rejected outcome buckets are exercised.
    """

    def __init__(self, records: Sequence[Mapping[str, Any]]) -> None:
        self._records_by_input: dict[str, deque[tuple[int, Mapping[str, Any]]]] = defaultdict(deque)
        for idx, rec in enumerate(records):
            self._records_by_input[str(rec.get("input", ""))].append((idx, rec))
        self._call_index = 0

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
        bucket = self._records_by_input.get(input_text)
        if bucket:
            idx, rec = bucket.popleft()
        else:
            idx, rec = self._call_index, {}
        self._call_index += 1

        record_id = str(rec.get("id", f"rec-{idx}"))
        category = str(rec.get("expected_category", "other"))
        priority = str(rec.get("expected_priority", "medium"))

        # Deterministic ~8% failure mix across 3 distinct outcome buckets (~92% valid):
        # mod 37 == 11 -> invalid_json  (7/240 ≈ 2.9%)
        # mod 37 == 23 -> schema_invalid (6/240 ≈ 2.5%)
        # mod 47 == 31 -> truncated      (5/240 ≈ 2.1%)
        finish_reason = "stop"
        if idx % 37 == 11:
            text = f'{{"category": "{category}", "priority": "{priority}", "summary": "broken'
        elif idx % 37 == 23:
            text = json.dumps(
                {
                    "category": category,
                    "priority": "urgent_invalid",
                    "requires_escalation": False,
                },
                ensure_ascii=False,
            )
        elif idx % 47 == 31:
            finish_reason = "length"
            text = f'{{"category": "{category}", "priority": "{priority}", "summary": "truncated'
        else:
            payload = {
                "category": category,
                "priority": priority,
                "summary": _build_summary(category, priority, record_id),
                "requires_escalation": priority in ("high", "critical") or category == "security",
            }
            text = json.dumps(payload, ensure_ascii=False)

        input_tokens = max(80, (len(prompt) + len(input_text)) // 4)
        output_tokens = max(25, len(text) // 4)
        return ProviderResponse(
            text=text,
            provider_reported_model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            finish_reason=finish_reason,
            attempts_count=1,
        )


def _find_eval_deployment(bundle: Mapping[str, Any], agent_id: str) -> Mapping[str, Any]:
    for dep in bundle.get("deployments", {}).get("deployments", []):
        if (
            dep.get("agent_id") == agent_id
            and dep.get("env") == "eval"
            and dep.get("status") == "active"
        ):
            return dep
    raise ValueError(f"No active 'eval' deployment found for agent_id={agent_id!r}")


async def run_eval(
    dataset_path: Path | str,
    manifest_path: Path | str,
    out_path: Path | str,
    base_url: str | None = None,
    token: str = _DEFAULT_EVAL_TOKEN,
    seed: int = 42,
) -> dict[str, Any]:
    """Execute evaluation over dataset records and write the JSON gate report."""
    d_path = Path(dataset_path).resolve()
    m_path = Path(manifest_path).resolve()
    repo_root = _infer_repo_root(m_path)

    manifest = yaml.safe_load(m_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, Mapping):
        raise ValueError(f"Invalid manifest YAML: {m_path}")

    records = load_dataset(d_path, manifest_path=m_path, repo_root=repo_root)

    gate_cfg = manifest.get("evals", {}).get("gate", {})
    min_samples = int(gate_cfg.get("min_samples", 200))
    min_clusters = int(gate_cfg.get("min_clusters", 30))
    n_resamples = int(gate_cfg.get("bootstrap_resamples", 10000))
    wilson_lower_bound_min = float(gate_cfg.get("wilson_lower_bound_min", 0.8))

    agent_id = str(manifest["agent_id"])
    manifest_version = str(manifest["version"])

    outcomes_count: dict[str, int] = {bucket: 0 for bucket in OUTCOME_BUCKETS}
    http_errors = 0
    models_used: Counter[str] = Counter()
    cluster_level_counts: Counter[str] = Counter()
    total_attempts = 0
    total_cost_usd = 0.0
    category_matches = 0
    priority_matches = 0
    exact_matches = 0
    binary_outcomes: list[int] = []
    cluster_ids: list[str] = []

    headers_base = {
        "Authorization": f"Bearer {token}",
        "X-Agent-ID": agent_id,
    }

    if base_url is None:
        bundle = load_bundle(repo_root)
        dep = _find_eval_deployment(bundle, agent_id)
        tenant_id = str(dep["tenant_id"])
        verifier = StaticTokenVerifier(
            {
                token: TokenClaims(
                    sub="eval-runner",
                    agent_id=agent_id,
                    tenant_id=tenant_id,
                    scopes=["infer:execute"],
                    allowed_envs=["eval"],
                )
            }
        )
        app = create_app(
            bundle=bundle,
            provider=EvalMockProvider(records),
            token_verifier=verifier,
            budget_store=InMemoryBudgetStore(),
            idempotency_store=IdempotencyStore(),
            audit_sink=InMemoryAuditSink(),
            alert_sink=InMemoryAlertSink(),
            endpoint_env="eval",
        )
        client_kwargs: dict[str, Any] = {
            "transport": httpx.ASGITransport(app=app),
            "base_url": "http://eval-gateway",
        }
        mode = "in_process_asgi"
    else:
        client_kwargs = {"base_url": base_url.rstrip("/"), "timeout": 30.0}
        mode = "remote_http"

    async with httpx.AsyncClient(**client_kwargs) as client:
        for idx, rec in enumerate(records):
            record_id = str(rec.get("id", f"rec-{idx:04d}"))
            req_headers = {
                **headers_base,
                "Idempotency-Key": f"eval-{record_id}",
            }
            payload = {
                "input": rec.get("input", ""),
                "metadata": rec.get("metadata", {}),
            }
            resp = await client.post("/v1/infer", json=payload, headers=req_headers)
            cluster_ids.append(str(rec["_cluster_id"]))
            cluster_level_counts[str(rec["_cluster_level"])] += 1

            if resp.status_code != 200:
                http_errors += 1
                binary_outcomes.append(0)
                try:
                    err_data = resp.json()
                    total_attempts += int(err_data.get("attempts_count", 0))
                    total_cost_usd += float(err_data.get("cost_usd", 0.0))
                except ValueError:
                    pass
                continue

            body = resp.json()
            outcome = str(body.get("outcome", ""))
            if outcome in outcomes_count:
                outcomes_count[outcome] += 1
            else:
                outcomes_count[outcome] = outcomes_count.get(outcome, 0) + 1

            attempts = int(body.get("attempts_count", 1))
            total_attempts += attempts
            cost_usd = float(body.get("cost_usd", 0.0))
            total_cost_usd += cost_usd

            reported_model = body.get("provider_reported_model") or body.get("model")
            if reported_model:
                models_used[str(reported_model)] += 1

            is_valid = outcome == "valid"
            binary_outcomes.append(1 if is_valid else 0)

            if is_valid and isinstance(body.get("data"), dict):
                data = body["data"]
                cat_ok = data.get("category") == rec.get("expected_category")
                prio_ok = data.get("priority") == rec.get("expected_priority")
                if cat_ok:
                    category_matches += 1
                if prio_ok:
                    priority_matches += 1
                if cat_ok and prio_ok:
                    exact_matches += 1

    n_requests = len(records)
    gate = evaluate_gate(
        outcomes=binary_outcomes,
        cluster_ids=cluster_ids,
        min_samples=min_samples,
        min_clusters=min_clusters,
        n_resamples=n_resamples,
        wilson_lower_bound_min=wilson_lower_bound_min,
        seed=seed,
    )

    try:
        dataset_label = str(d_path.relative_to(repo_root))
    except ValueError:
        dataset_label = str(d_path)
    try:
        manifest_label = str(m_path.relative_to(repo_root))
    except ValueError:
        manifest_label = str(m_path)

    report: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "agent_id": agent_id,
        "manifest_version": manifest_version,
        "dataset": dataset_label,
        "manifest": manifest_label,
        "n_samples": n_requests,
        "n_clusters": gate["n_clusters"],
        "cluster_level_counts": dict(cluster_level_counts),
        "outcomes": outcomes_count,
        "http_errors": http_errors,
        "quality_metrics": {
            "category_match_rate": category_matches / n_requests if n_requests else 0.0,
            "priority_match_rate": priority_matches / n_requests if n_requests else 0.0,
            "exact_match_rate": exact_matches / n_requests if n_requests else 0.0,
        },
        "total_attempts": total_attempts,
        "avg_attempts_per_request": total_attempts / n_requests if n_requests else 0.0,
        "models_used": dict(models_used),
        "total_cost_usd": round(total_cost_usd, 8),
        "avg_cost_usd": round(total_cost_usd / n_requests, 8) if n_requests else 0.0,
        "gate": gate,
        "passed": gate["passed"],
    }

    output_file = Path(out_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    output_file.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return report


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run gateway evaluation dataset and evaluate statistical acceptance gate."
    )
    parser.add_argument("--dataset", required=True, help="Path to JSONL evaluation dataset")
    parser.add_argument("--manifest", required=True, help="Path to agent manifest YAML")
    parser.add_argument("--out", required=True, help="Path to write JSON evaluation report")
    parser.add_argument(
        "--base-url",
        default=None,
        help="Optional live gateway base URL (defaults to in-process ASGI app)",
    )
    parser.add_argument(
        "--token",
        default=_DEFAULT_EVAL_TOKEN,
        help="Bearer token for /v1/infer requests",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="RNG seed for clustered bootstrap resampling",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    report = asyncio.run(
        run_eval(
            dataset_path=args.dataset,
            manifest_path=args.manifest,
            out_path=args.out,
            base_url=args.base_url,
            token=args.token,
            seed=args.seed,
        )
    )
    gate = report["gate"]
    w = gate["wilson_95"]
    b = gate["bootstrap_95"]
    status = "PASS" if report["passed"] else "FAIL"
    boot_summary = (
        f"[{b['ci_lower_95']:.4f}, {b['ci_upper_95']:.4f}] deff={b['design_effect']:.3f}"
        if "ci_lower_95" in b
        else str(b.get("error", "unavailable"))
    )
    print(
        f"EVAL {status}: N={report['n_samples']} clusters={report['n_clusters']} "
        f"valid={report['outcomes']['valid']} ({gate['point_estimate']:.4f}) "
        f"wilson95=[{w['lower']:.4f}, {w['upper']:.4f}] "
        f"bootstrap95={boot_summary} "
        f"outcomes={report['outcomes']} "
        f"attempts={report['total_attempts']} "
        f"cost_usd={report['total_cost_usd']:.6f} "
        f"report={args.out}"
    )
    if not report["passed"]:
        print(f"Gate failure reasons: {'; '.join(gate['reasons'])}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
