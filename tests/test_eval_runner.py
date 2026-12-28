"""Unit and end-to-end tests for the evaluation runner, loader, and statistics."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from evals.runners.dataset_loader import (
    DatasetIntegrityError,
    load_dataset,
    resolve_cluster_id,
)
from evals.runners.run_eval import run_eval
from evals.runners.stats import clustered_bootstrap, evaluate_gate, wilson_ci

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = REPO_ROOT / "prompts/triage-assistant/v1.0.0.manifest.yaml"
HOLDOUT_PATH = REPO_ROOT / "evals/datasets/triage-holdout-v1.jsonl"


# ---------------------------------------------------------------------------
# resolve_cluster_id
# ---------------------------------------------------------------------------


def test_resolve_cluster_id_strict_hierarchy() -> None:
    assert resolve_cluster_id(
        {"document_id": "doc-1", "client_id": "cli-1", "template_id": "tpl-1"}
    ) == ("document:doc-1", "document_id")

    assert resolve_cluster_id(
        {"document_id": "", "client_id": "cli-2", "template_id": "tpl-2"}
    ) == ("client:cli-2", "client_id")

    assert resolve_cluster_id(
        {"client_id": "cli-3", "template_id": "tpl-3"}
    ) == ("client:cli-3", "client_id")

    assert resolve_cluster_id(
        {"document_id": "   ", "client_id": None, "template_id": "tpl-4"}
    ) == ("template:tpl-4", "template_id")


def test_resolve_cluster_id_missing_metadata_fails_closed() -> None:
    with pytest.raises(DatasetIntegrityError, match="Missing cluster identifier"):
        resolve_cluster_id({}, record_id="r-1")

    with pytest.raises(DatasetIntegrityError, match="Missing cluster identifier"):
        resolve_cluster_id({"document_id": " ", "client_id": "", "template_id": None})

    with pytest.raises(DatasetIntegrityError, match="must be a mapping"):
        resolve_cluster_id("not-a-dict")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# dataset_loader SHA-256 verification
# ---------------------------------------------------------------------------


def test_load_dataset_valid_manifest_sha256() -> None:
    records = load_dataset(HOLDOUT_PATH, manifest_path=MANIFEST_PATH, repo_root=REPO_ROOT)
    assert len(records) == 240
    assert all("_cluster_id" in r and "_cluster_level" in r for r in records)
    levels = {r["_cluster_level"] for r in records}
    assert levels == {"document_id", "client_id", "template_id"}


def test_load_dataset_rejects_tampered_file(tmp_path: Path) -> None:
    tampered = tmp_path / "triage-holdout-v1.jsonl"
    tampered.write_text(HOLDOUT_PATH.read_text(encoding="utf-8") + "\n", encoding="utf-8")

    manifest_copy = tmp_path / "v1.0.0.manifest.yaml"
    manifest_text = MANIFEST_PATH.read_text(encoding="utf-8").replace(
        "evals/datasets/triage-holdout-v1.jsonl",
        "triage-holdout-v1.jsonl",
    )
    # Also modify content so normalized SHA-256 truly differs (trailing newline matters).
    tampered.write_text(
        HOLDOUT_PATH.read_text(encoding="utf-8").replace("holdout-0001", "holdout-9999"),
        encoding="utf-8",
    )
    manifest_copy.write_text(manifest_text, encoding="utf-8")

    with pytest.raises(DatasetIntegrityError, match="SHA-256 mismatch"):
        load_dataset(tampered, manifest_path=manifest_copy, repo_root=tmp_path)


def test_load_dataset_rejects_missing_manifest_entry(tmp_path: Path) -> None:
    unregistered = tmp_path / "other.jsonl"
    unregistered.write_text(
        json.dumps(
            {
                "id": "x-1",
                "input": "hello",
                "metadata": {"document_id": "doc-x"},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    with pytest.raises(DatasetIntegrityError, match="not registered in manifest"):
        load_dataset(unregistered, manifest_path=MANIFEST_PATH, repo_root=REPO_ROOT)


# ---------------------------------------------------------------------------
# wilson_ci
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("successes", "n", "expected_low", "expected_high"),
    [
        (190, 200, 0.9104, 0.9727),
        (0, 10, 0.0, 0.2775),
        (10, 10, 0.7225, 1.0),
        (160, 200, 0.7391, 0.8495),
    ],
)
def test_wilson_ci_known_values(
    successes: int,
    n: int,
    expected_low: float,
    expected_high: float,
) -> None:
    low, high = wilson_ci(successes, n)
    assert low == pytest.approx(expected_low, abs=1e-4)
    assert high == pytest.approx(expected_high, abs=1e-4)


def test_wilson_ci_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        wilson_ci(0, 0)
    with pytest.raises(ValueError):
        wilson_ci(11, 10)
    with pytest.raises(ValueError):
        wilson_ci(-1, 10)


# ---------------------------------------------------------------------------
# clustered_bootstrap
# ---------------------------------------------------------------------------


def test_clustered_bootstrap_rejects_too_few_clusters() -> None:
    outcomes = [1] * 100
    clusters = [f"c-{i % 29}" for i in range(100)]
    with pytest.raises(ValueError, match="at least 30 clusters"):
        clustered_bootstrap(outcomes, clusters, n_resamples=1000, min_clusters=30)


def test_clustered_bootstrap_deterministic_and_design_effect() -> None:
    # High intra-cluster correlation: 40 clusters of 10 identical outcomes each
    # (32 all-1 clusters, 8 all-0 clusters) -> p = 0.80, design_effect >> 1.0.
    outcomes: list[int] = []
    clusters: list[str] = []
    for c in range(40):
        val = 1 if c < 32 else 0
        for _ in range(10):
            outcomes.append(val)
            clusters.append(f"cluster-{c:02d}")

    res1 = clustered_bootstrap(outcomes, clusters, n_resamples=10000, seed=123, min_clusters=30)
    res2 = clustered_bootstrap(outcomes, clusters, n_resamples=10000, seed=123, min_clusters=30)

    assert res1 == res2
    assert res1["n_samples"] == 400
    assert res1["n_clusters"] == 40
    assert res1["n_resamples"] == 10000
    assert res1["point_estimate"] == pytest.approx(0.8)
    assert res1["ci_lower_95"] <= res1["point_estimate"] <= res1["ci_upper_95"]
    assert res1["design_effect"] > 1.0
    assert res1["clustered_se"] > res1["srs_se"]


def test_clustered_bootstrap_handles_constant_outcomes() -> None:
    outcomes = [1] * 60
    clusters = [f"c-{i % 30}" for i in range(60)]
    res = clustered_bootstrap(outcomes, clusters, n_resamples=500, seed=7, min_clusters=30)
    assert res["point_estimate"] == 1.0
    assert res["design_effect"] == 1.0
    assert res["srs_se"] == 0.0


# ---------------------------------------------------------------------------
# evaluate_gate
# ---------------------------------------------------------------------------


def test_evaluate_gate_pass() -> None:
    outcomes = [1 if i % 10 != 0 else 0 for i in range(240)]  # 216/240 = 0.90
    clusters = [f"c-{i % 40}" for i in range(240)]
    gate = evaluate_gate(outcomes, clusters, min_samples=200, min_clusters=30, n_resamples=2000)
    assert gate["passed"] is True
    assert gate["reasons"] == []
    assert all(gate["checks"].values())
    assert gate["wilson_95"]["lower"] >= 0.8
    assert "design_effect" in gate["bootstrap_95"]


def test_evaluate_gate_fail_cases() -> None:
    # N < 200
    g_n = evaluate_gate(
        [1] * 150,
        [f"c-{i % 30}" for i in range(150)],
        min_samples=200,
        min_clusters=30,
        n_resamples=500,
    )
    assert g_n["passed"] is False
    assert g_n["checks"]["min_samples"] is False

    # clusters < 30
    g_c = evaluate_gate(
        [1] * 240,
        [f"c-{i % 20}" for i in range(240)],
        min_samples=200,
        min_clusters=30,
        n_resamples=500,
    )
    assert g_c["passed"] is False
    assert g_c["checks"]["min_clusters"] is False
    assert "error" in g_c["bootstrap_95"]

    # wilson_lower < 0.8 (160/200 -> lower ≈ 0.7391)
    g_w = evaluate_gate(
        [1] * 160 + [0] * 40,
        [f"c-{i % 40}" for i in range(200)],
        min_samples=200,
        min_clusters=30,
        n_resamples=500,
    )
    assert g_w["passed"] is False
    assert g_w["checks"]["wilson_lower_bound"] is False


# ---------------------------------------------------------------------------
# End-to-end eval run
# ---------------------------------------------------------------------------


def test_end_to_end_eval_holdout(tmp_path: Path) -> None:
    out_file = tmp_path / "reports" / "holdout.report.json"
    report = asyncio.run(
        run_eval(
            dataset_path=HOLDOUT_PATH,
            manifest_path=MANIFEST_PATH,
            out_path=out_file,
        )
    )
    assert out_file.is_file()
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded == report

    assert loaded["passed"] is True
    assert loaded["n_samples"] == 240
    assert loaded["n_clusters"] >= 30
    assert loaded["http_errors"] == 0
    assert loaded["gate"]["bootstrap_95"]["n_resamples"] == 10000
    assert "design_effect" in loaded["gate"]["bootstrap_95"]
    assert loaded["gate"]["wilson_95"]["lower"] >= 0.8

    outcomes = loaded["outcomes"]
    for bucket in ("valid", "invalid_json", "schema_invalid", "truncated", "rejected"):
        assert bucket in outcomes
    assert sum(outcomes.values()) == 240
    assert outcomes["invalid_json"] > 0
    assert outcomes["schema_invalid"] > 0
    assert outcomes["truncated"] > 0

    assert loaded["total_attempts"] >= 240
    assert loaded["avg_attempts_per_request"] >= 1.0
    assert loaded["models_used"]
    assert loaded["total_cost_usd"] > 0.0
    assert loaded["avg_cost_usd"] > 0.0
