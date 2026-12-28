"""Statistical primitives for evaluation gates: Wilson CI and clustered bootstrap."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any

import numpy as np


def wilson_ci(
    successes: int,
    n: int,
    z: float = 1.959963984540054,
) -> tuple[float, float]:
    """Return the exact Wilson score confidence interval (lower, upper) for a proportion."""
    if n <= 0:
        raise ValueError(f"n must be positive, got {n}")
    if successes < 0 or successes > n:
        raise ValueError(f"successes must be in [0, {n}], got {successes}")
    if z <= 0 or not math.isfinite(z):
        raise ValueError(f"z must be a positive finite float, got {z}")

    p = successes / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((p * (1.0 - p) / n) + (z2 / (4.0 * n * n)))
    lower = max(0.0, center - half)
    upper = min(1.0, center + half)
    return (lower, upper)


def clustered_bootstrap(
    outcomes: Sequence[int | bool | float],
    cluster_ids: Sequence[str],
    n_resamples: int = 10000,
    seed: int = 42,
    min_clusters: int = 30,
) -> dict[str, Any]:
    """Run vectorized whole-cluster bootstrap resampling with replacement.

    Resamples clusters uniformly with replacement `n_resamples` times and computes
    the cluster-size-weighted mean outcome for each resample.
    """
    if len(outcomes) != len(cluster_ids):
        raise ValueError(
            f"outcomes and cluster_ids must have equal length "
            f"({len(outcomes)} != {len(cluster_ids)})"
        )
    if len(outcomes) == 0:
        raise ValueError("outcomes must be non-empty")
    if n_resamples <= 0:
        raise ValueError(f"n_resamples must be positive, got {n_resamples}")
    if min_clusters < 1:
        raise ValueError(f"min_clusters must be >= 1, got {min_clusters}")

    y = np.asarray(outcomes, dtype=np.float64)
    if not np.all(np.isfinite(y)):
        raise ValueError("outcomes must contain only finite values")

    unique_clusters = sorted(set(cluster_ids))
    n_clusters = len(unique_clusters)
    if n_clusters < min_clusters:
        raise ValueError(
            f"Clustered bootstrap requires at least {min_clusters} clusters, got {n_clusters}"
        )

    cluster_to_idx = {cid: idx for idx, cid in enumerate(unique_clusters)}
    indices = np.fromiter(
        (cluster_to_idx[cid] for cid in cluster_ids),
        dtype=np.int64,
        count=len(cluster_ids),
    )

    cluster_sums = np.bincount(indices, weights=y, minlength=n_clusters)
    cluster_counts = np.bincount(indices, minlength=n_clusters).astype(np.float64)

    rng = np.random.default_rng(seed)
    boot_means = np.empty(n_resamples, dtype=np.float64)

    # Chunk resampling to keep memory bounded even for large cluster counts.
    batch_size = max(1, min(n_resamples, 10_000_000 // max(1, n_clusters)))
    offset = 0
    while offset < n_resamples:
        take = min(batch_size, n_resamples - offset)
        sampled = rng.integers(0, n_clusters, size=(take, n_clusters))
        sum_draw = cluster_sums[sampled].sum(axis=1)
        count_draw = cluster_counts[sampled].sum(axis=1)
        boot_means[offset : offset + take] = sum_draw / count_draw
        offset += take

    n_samples = int(y.shape[0])
    point_estimate = float(y.mean())
    ci_lower_95, ci_upper_95 = (float(v) for v in np.percentile(boot_means, [2.5, 97.5]))

    var_boot = float(np.var(boot_means, ddof=1)) if n_resamples > 1 else 0.0
    var_srs = point_estimate * (1.0 - point_estimate) / n_samples

    if var_srs <= 0.0:
        design_effect = 1.0
        srs_se = 0.0
    else:
        design_effect = var_boot / var_srs
        srs_se = math.sqrt(var_srs)

    clustered_se = math.sqrt(var_boot)

    return {
        "point_estimate": point_estimate,
        "ci_lower_95": ci_lower_95,
        "ci_upper_95": ci_upper_95,
        "n_samples": n_samples,
        "n_clusters": n_clusters,
        "n_resamples": int(n_resamples),
        "design_effect": float(design_effect),
        "srs_se": float(srs_se),
        "clustered_se": float(clustered_se),
    }


def evaluate_gate(
    outcomes: Sequence[int | bool | float],
    cluster_ids: Sequence[str],
    min_samples: int = 200,
    min_clusters: int = 30,
    n_resamples: int = 10000,
    wilson_lower_bound_min: float = 0.8,
    seed: int = 42,
) -> dict[str, Any]:
    """Evaluate the statistical acceptance gate using Wilson CI and clustered bootstrap."""
    if len(outcomes) != len(cluster_ids):
        raise ValueError(
            f"outcomes and cluster_ids must have equal length "
            f"({len(outcomes)} != {len(cluster_ids)})"
        )

    n_samples = len(outcomes)
    n_clusters = len(set(cluster_ids))
    successes = sum(1 for v in outcomes if bool(v))

    if n_samples > 0:
        wilson_lower, wilson_upper = wilson_ci(successes, n_samples)
        point_estimate = successes / n_samples
    else:
        wilson_lower, wilson_upper = 0.0, 0.0
        point_estimate = 0.0

    bootstrap_result: dict[str, Any]
    if n_samples > 0 and n_clusters >= min_clusters:
        bootstrap_result = clustered_bootstrap(
            outcomes=outcomes,
            cluster_ids=cluster_ids,
            n_resamples=n_resamples,
            seed=seed,
            min_clusters=min_clusters,
        )
    else:
        bootstrap_result = {
            "error": (
                f"Clustered bootstrap skipped: n_clusters={n_clusters} < min_clusters={min_clusters}"
                if n_samples > 0
                else "Clustered bootstrap skipped: n_samples=0"
            ),
            "n_samples": n_samples,
            "n_clusters": n_clusters,
            "n_resamples": int(n_resamples),
            "min_clusters": int(min_clusters),
        }

    checks = {
        "min_samples": n_samples >= min_samples,
        "min_clusters": n_clusters >= min_clusters,
        "wilson_lower_bound": wilson_lower >= wilson_lower_bound_min,
    }

    reasons: list[str] = []
    if not checks["min_samples"]:
        reasons.append(f"n_samples ({n_samples}) < min_samples ({min_samples})")
    if not checks["min_clusters"]:
        reasons.append(f"n_clusters ({n_clusters}) < min_clusters ({min_clusters})")
    if not checks["wilson_lower_bound"]:
        reasons.append(
            f"wilson_lower_95 ({wilson_lower:.4f}) < "
            f"wilson_lower_bound_min ({wilson_lower_bound_min:.4f})"
        )

    return {
        "passed": all(checks.values()),
        "checks": checks,
        "reasons": reasons,
        "thresholds": {
            "min_samples": int(min_samples),
            "min_clusters": int(min_clusters),
            "n_resamples": int(n_resamples),
            "wilson_lower_bound_min": float(wilson_lower_bound_min),
        },
        "n_samples": n_samples,
        "n_clusters": n_clusters,
        "successes": successes,
        "point_estimate": point_estimate,
        "wilson_95": {
            "lower": wilson_lower,
            "upper": wilson_upper,
        },
        "bootstrap_95": bootstrap_result,
    }
