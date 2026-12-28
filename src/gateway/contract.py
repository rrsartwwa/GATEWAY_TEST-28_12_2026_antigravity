"""Canonical hashing and atomic bundle integrity verification for manifests."""

from __future__ import annotations

import hashlib
import json
import math
import sys
import unicodedata
from pathlib import Path
from typing import Any, Mapping

import yaml


class ContractIntegrityError(ValueError):
    """Raised when a manifest or any artifact referenced by it fails integrity checks."""


def _normalize_value(value: Any) -> Any:
    """Recursively NFC-normalize strings and dict keys, rejecting non-finite floats."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ContractIntegrityError(f"Non-finite float is not allowed in canonical JSON: {value!r}")
        return value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, Mapping):
        normalized_dict: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ContractIntegrityError(f"Object keys must be strings, got {type(k).__name__}: {k!r}")
            nk = unicodedata.normalize("NFC", k)
            if nk in normalized_dict:
                raise ContractIntegrityError(f"Duplicate key after NFC normalization: {nk!r}")
            normalized_dict[nk] = _normalize_value(v)
        return normalized_dict
    if isinstance(value, (list, tuple)):
        return [_normalize_value(item) for item in value]
    raise ContractIntegrityError(f"Unsupported type in canonical JSON: {type(value).__name__}")


def canonical_json_bytes(obj: Any) -> bytes:
    """Return canonical UTF-8 JSON bytes: NFC-normalized, sorted keys, compact separators."""
    normalized = _normalize_value(obj)
    serialized = json.dumps(
        normalized,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    return serialized.encode("utf-8")


def _normalize_text(content: str | bytes) -> str:
    if isinstance(content, (bytes, bytearray)):
        text = bytes(content).decode("utf-8")
    elif isinstance(content, str):
        text = content
    else:
        raise TypeError(f"Expected str or bytes, got {type(content).__name__}")
    if text.startswith("\ufeff"):
        text = text[1:]
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return unicodedata.normalize("NFC", text)


def normalized_text_sha256(content: str | bytes) -> str:
    """Compute SHA-256 hex digest of UTF-8 text after BOM strip, LF and NFC normalization."""
    return hashlib.sha256(_normalize_text(content).encode("utf-8")).hexdigest()


def semantic_json_sha256(content: Any) -> str:
    """Compute SHA-256 hex digest of the canonical JSON representation of a JSON object or text."""
    if isinstance(content, (str, bytes, bytearray)):
        parsed = json.loads(_normalize_text(content))
    else:
        parsed = content
    return hashlib.sha256(canonical_json_bytes(parsed)).hexdigest()


def _load_manifest(manifest: Mapping[str, Any] | str | Path) -> dict[str, Any]:
    if isinstance(manifest, Mapping):
        return dict(manifest)
    path = Path(manifest)
    if not path.is_file():
        raise ContractIntegrityError(f"Manifest file not found: {path}")
    raw = _normalize_text(path.read_bytes())
    loaded = yaml.safe_load(raw)
    if not isinstance(loaded, dict):
        raise ContractIntegrityError(f"Manifest root must be a mapping: {path}")
    return loaded


def contract_hash(manifest: Mapping[str, Any] | str | Path) -> str:
    """Compute deterministic SHA-256 contract hash for a manifest mapping or YAML file path."""
    data = _load_manifest(manifest)
    return hashlib.sha256(canonical_json_bytes(data)).hexdigest()


def _infer_repo_root(manifest_path: Path) -> Path:
    resolved = manifest_path.resolve()
    for parent in resolved.parents:
        if (parent / "pyproject.toml").is_file() or (parent / ".git").exists():
            return parent
    return resolved.parents[2] if len(resolved.parents) >= 3 else resolved.parent


def _require_path(root: Path, ref: str, label: str) -> Path:
    if not isinstance(ref, str) or not ref.strip():
        raise ContractIntegrityError(f"Missing or invalid {label} reference: {ref!r}")
    target = (root / ref).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError as exc:
        raise ContractIntegrityError(f"{label} escapes repo root: {ref!r}") from exc
    if not target.is_file():
        raise ContractIntegrityError(f"Referenced {label} file does not exist: {ref}")
    return target


def verify_manifest_integrity(
    manifest_path: str | Path,
    repo_root: str | Path | None = None,
    bundle_sha256_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify atomic bundle integrity: referenced file hashes, contract_hash, and bundle.sha256."""
    mpath = Path(manifest_path).resolve()
    root = Path(repo_root).resolve() if repo_root is not None else _infer_repo_root(mpath)
    manifest = _load_manifest(mpath)
    checked: dict[str, str] = {}

    prompt = manifest.get("prompt")
    if not isinstance(prompt, Mapping):
        raise ContractIntegrityError("Manifest missing 'prompt' mapping")

    template_ref = prompt.get("template_ref")
    template_expected = prompt.get("template_sha256")
    template_path = _require_path(root, str(template_ref), "prompt.template_ref")
    template_actual = normalized_text_sha256(template_path.read_bytes())
    if template_actual != template_expected:
        raise ContractIntegrityError(
            f"prompt.template_sha256 mismatch for {template_ref}: expected {template_expected}, got {template_actual}"
        )
    checked["prompt.template_ref"] = template_actual

    schema_ref = prompt.get("output_schema_ref")
    schema_expected = prompt.get("output_schema_sha256")
    schema_path = _require_path(root, str(schema_ref), "prompt.output_schema_ref")
    schema_actual = semantic_json_sha256(schema_path.read_bytes())
    if schema_actual != schema_expected:
        raise ContractIntegrityError(
            f"prompt.output_schema_sha256 mismatch for {schema_ref}: expected {schema_expected}, got {schema_actual}"
        )
    checked["prompt.output_schema_ref"] = schema_actual

    model_policy = manifest.get("model_policy")
    if not isinstance(model_policy, Mapping):
        raise ContractIntegrityError("Manifest missing 'model_policy' mapping")

    dest_ref = model_policy.get("destination_ref")
    dest_expected = model_policy.get("destination_sha256")
    dest_path = _require_path(root, str(dest_ref), "model_policy.destination_ref")
    dest_actual = normalized_text_sha256(dest_path.read_bytes())
    if dest_actual != dest_expected:
        raise ContractIntegrityError(
            f"model_policy.destination_sha256 mismatch for {dest_ref}: expected {dest_expected}, got {dest_actual}"
        )
    checked["model_policy.destination_ref"] = dest_actual

    evals = manifest.get("evals")
    if not isinstance(evals, Mapping) or not isinstance(evals.get("datasets"), Mapping):
        raise ContractIntegrityError("Manifest missing 'evals.datasets' mapping")

    for name, entry in evals["datasets"].items():
        if not isinstance(entry, Mapping):
            raise ContractIntegrityError(f"evals.datasets.{name} must be a mapping")
        ds_ref = entry.get("ref")
        ds_expected = entry.get("sha256")
        ds_path = _require_path(root, str(ds_ref), f"evals.datasets.{name}.ref")
        ds_actual = normalized_text_sha256(ds_path.read_bytes())
        if ds_actual != ds_expected:
            raise ContractIntegrityError(
                f"evals.datasets.{name}.sha256 mismatch for {ds_ref}: expected {ds_expected}, got {ds_actual}"
            )
        checked[f"evals.datasets.{name}"] = ds_actual

    computed_hash = contract_hash(manifest)

    candidate_bundle = Path(bundle_sha256_path) if bundle_sha256_path is not None else (mpath.parent / "bundle.sha256")
    if bundle_sha256_path is not None or candidate_bundle.is_file():
        if not candidate_bundle.is_file():
            raise ContractIntegrityError(f"bundle.sha256 file not found: {candidate_bundle}")
        bundle_expected = candidate_bundle.read_text(encoding="utf-8").strip()
        if bundle_expected != computed_hash:
            raise ContractIntegrityError(
                f"bundle.sha256 mismatch ({candidate_bundle}): expected {bundle_expected}, got {computed_hash}"
            )
        checked["bundle.sha256"] = bundle_expected

    return {
        "ok": True,
        "contract_hash": computed_hash,
        "manifest_path": str(mpath),
        "checked_refs": checked,
    }


def _main(argv: list[str]) -> int:
    if not argv or argv[0] in {"-h", "--help"}:
        print("Usage: python -m gateway.contract <manifest.yaml> [--verify-bundle]", file=sys.stderr)
        return 2 if not argv else 0
    manifest_arg = argv[0]
    if "--verify-bundle" in argv[1:]:
        result = verify_manifest_integrity(manifest_arg)
        print(result["contract_hash"])
    else:
        print(contract_hash(manifest_arg))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
