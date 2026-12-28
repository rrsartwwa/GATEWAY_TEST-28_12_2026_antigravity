"""Evaluation runner package for contract-locked gateway inference benchmarks."""

from __future__ import annotations

import sys
from pathlib import Path

# Ensure repository src/ is ahead of the repo root (which holds YAML dir `gateway/`
# that Python would otherwise resolve as an empty namespace package).
_repo_src = str(Path(__file__).resolve().parents[2] / "src")
if Path(_repo_src).is_dir() and _repo_src not in sys.path:
    sys.path.insert(0, _repo_src)
_loaded_gw = sys.modules.get("gateway")
if _loaded_gw is not None and getattr(_loaded_gw, "__file__", None) is None:
    del sys.modules["gateway"]

from evals.runners.dataset_loader import (
    DatasetIntegrityError,
    load_dataset,
    resolve_cluster_id,
)
from evals.runners.stats import (
    clustered_bootstrap,
    evaluate_gate,
    wilson_ci,
)

__all__ = [
    "DatasetIntegrityError",
    "clustered_bootstrap",
    "evaluate_gate",
    "load_dataset",
    "resolve_cluster_id",
    "wilson_ci",
]
