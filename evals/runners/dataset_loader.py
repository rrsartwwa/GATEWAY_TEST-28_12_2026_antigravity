"""Fail-closed JSONL dataset loader with manifest SHA-256 verification and cluster resolution."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from gateway.contract import normalized_text_sha256

_CLUSTER_HIERARCHY: tuple[tuple[str, str], ...] = (
    ("document_id", "document"),
    ("client_id", "client"),
    ("template_id", "template"),
)


class DatasetIntegrityError(ValueError):
    """Raised when a dataset fails integrity, manifest hash, or cluster metadata checks."""


def _infer_repo_root(path: Path) -> Path:
    resolved = path.resolve()
    for parent in resolved.parents:
        if (parent / "pyproject.toml").is_file() or (parent / ".git").exists():
            return parent
    return resolved.parents[2] if len(resolved.parents) >= 3 else resolved.parent


def resolve_cluster_id(
    metadata: Mapping[str, Any],
    record_id: str | None = None,
) -> tuple[str, str]:
    """Resolve (cluster_key, cluster_unit_level) using strict hierarchy:

    1. document_id -> (f"document:{val}", "document_id")
    2. client_id   -> (f"client:{val}", "client_id")
    3. template_id -> (f"template:{val}", "template_id")

    Raises DatasetIntegrityError if none of the three keys is a non-empty string.
    """
    rec_label = f" (record {record_id!r})" if record_id else ""
    if not isinstance(metadata, Mapping):
        raise DatasetIntegrityError(
            f"Record metadata must be a mapping for cluster resolution{rec_label}"
        )

    for field, prefix in _CLUSTER_HIERARCHY:
        value = metadata.get(field)
        if isinstance(value, str):
            cleaned = value.strip()
            if cleaned:
                return (f"{prefix}:{cleaned}", field)

    raise DatasetIntegrityError(
        f"Missing cluster identifier in metadata{rec_label}; "
        "expected non-empty document_id, client_id, or template_id"
    )


def _verify_dataset_against_manifest(
    dataset_path: Path,
    manifest_path: Path,
    repo_root: Path | None,
) -> None:
    if not manifest_path.is_file():
        raise DatasetIntegrityError(f"Manifest file not found: {manifest_path}")

    root = repo_root.resolve() if repo_root is not None else _infer_repo_root(manifest_path)
    try:
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise DatasetIntegrityError(f"Failed to parse manifest YAML {manifest_path}: {exc}") from exc

    if not isinstance(manifest, Mapping):
        raise DatasetIntegrityError(f"Manifest root must be a mapping: {manifest_path}")

    evals_section = manifest.get("evals")
    datasets_section = evals_section.get("datasets") if isinstance(evals_section, Mapping) else None
    if not isinstance(datasets_section, Mapping):
        raise DatasetIntegrityError(
            f"Manifest missing 'evals.datasets' mapping: {manifest_path}"
        )

    target_resolved = dataset_path.resolve()
    matched_name: str | None = None
    matched_entry: Mapping[str, Any] | None = None

    for name, entry in datasets_section.items():
        if not isinstance(entry, Mapping):
            continue
        ref = entry.get("ref")
        if not isinstance(ref, str) or not ref.strip():
            continue
        candidate = (root / ref).resolve()
        if candidate == target_resolved:
            matched_name = str(name)
            matched_entry = entry
            break

    if matched_entry is None:
        raise DatasetIntegrityError(
            f"Dataset {dataset_path} is not registered in manifest {manifest_path} "
            "under evals.datasets"
        )

    expected_sha256 = matched_entry.get("sha256")
    if not isinstance(expected_sha256, str) or not expected_sha256.strip():
        raise DatasetIntegrityError(
            f"Manifest entry evals.datasets.{matched_name} missing valid 'sha256'"
        )

    actual_sha256 = normalized_text_sha256(dataset_path.read_bytes())
    if actual_sha256 != expected_sha256.strip():
        raise DatasetIntegrityError(
            f"Dataset SHA-256 mismatch for evals.datasets.{matched_name} ({dataset_path}): "
            f"expected {expected_sha256.strip()}, got {actual_sha256}"
        )


def load_dataset(
    dataset_path: Path | str,
    manifest_path: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Load a JSONL dataset, optionally verifying its SHA-256 against a manifest,
    and attach `_cluster_id` and `_cluster_level` to every record.
    """
    d_path = Path(dataset_path).resolve()
    if not d_path.is_file():
        raise DatasetIntegrityError(f"Dataset file not found: {d_path}")

    if manifest_path is not None:
        m_path = Path(manifest_path).resolve()
        r_root = Path(repo_root).resolve() if repo_root is not None else None
        _verify_dataset_against_manifest(d_path, m_path, r_root)

    try:
        raw_text = d_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DatasetIntegrityError(f"Failed to read dataset {d_path}: {exc}") from exc

    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            item = json.loads(stripped)
        except ValueError as exc:
            raise DatasetIntegrityError(
                f"Invalid JSON at {d_path}:{line_no}: {exc}"
            ) from exc
        if not isinstance(item, dict):
            raise DatasetIntegrityError(
                f"Dataset record must be a JSON object at {d_path}:{line_no}"
            )

        record_id = item.get("id")
        record_id_str = str(record_id) if record_id is not None else f"line-{line_no}"
        cluster_id, cluster_level = resolve_cluster_id(
            item.get("metadata"),  # type: ignore[arg-type]
            record_id=record_id_str,
        )
        enriched = dict(item)
        enriched["_cluster_id"] = cluster_id
        enriched["_cluster_level"] = cluster_level
        records.append(enriched)

    if not records:
        raise DatasetIntegrityError(f"Dataset contains no records: {d_path}")

    return records
