"""Fail-closed bundle loader, validator, and lookup helpers for the gateway."""

from __future__ import annotations

import hashlib
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import yaml

from gateway.contract import ContractIntegrityError, canonical_json_bytes, verify_manifest_integrity

_REQUIRED_FILES = ("models", "pricing", "routes", "budgets", "deployments")


class BundleConfigError(ValueError):
    """Raised when gateway configuration files fail fail-closed validation."""


def _parse_iso_utc(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise BundleConfigError(f"{label} must be a non-empty ISO-8601 string")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise BundleConfigError(f"{label} is not a valid ISO-8601 timestamp: {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _require_non_empty_str(mapping: Mapping[str, Any], key: str, label: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise BundleConfigError(f"{label}.{key} must be a non-empty string")
    return value


def _require_non_negative_number(mapping: Mapping[str, Any], key: str, label: str) -> float:
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise BundleConfigError(f"{label}.{key} must be a finite number")
    if value < 0:
        raise BundleConfigError(f"{label}.{key} must be non-negative")
    return float(value)


def _forbid_key_recursive(obj: Any, forbidden_key: str, path: str) -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if k == forbidden_key:
                raise BundleConfigError(f"Forbidden field {forbidden_key!r} found at {path}.{k}")
            _forbid_key_recursive(v, forbidden_key, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _forbid_key_recursive(item, forbidden_key, f"{path}[{idx}]")


def _resolve_under_root(root: Path, ref: str, label: str) -> Path:
    if not isinstance(ref, str) or not ref.strip():
        raise BundleConfigError(f"{label} must be a non-empty relative path")
    target = (root / ref).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError as exc:
        raise BundleConfigError(f"{label} escapes repository root: {ref!r}") from exc
    if not target.is_file():
        raise BundleConfigError(f"{label} does not exist: {ref}")
    return target


def _load_yaml_mapping(path: Path, label: str) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise BundleConfigError(f"Failed to parse YAML for {label} ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise BundleConfigError(f"{label} root must be a YAML mapping: {path}")
    return data


def _load_json_mapping(path: Path, label: str) -> dict[str, Any]:
    import json

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BundleConfigError(f"Failed to parse JSON for {label} ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise BundleConfigError(f"{label} root must be a JSON object: {path}")
    return data


def deployment_config_hash(docs: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 hash over the canonical bundle YAML docs."""
    if all(k in docs for k in _REQUIRED_FILES):
        core = {k: docs[k] for k in _REQUIRED_FILES}
    else:
        core = docs
    return hashlib.sha256(canonical_json_bytes(core)).hexdigest()


def _check_forbidden_paths(root: Path) -> None:
    if (root / "gateway" / "agents.yaml").exists():
        raise BundleConfigError("Forbidden legacy file gateway/agents.yaml exists")
    if (root / "contracts").exists():
        raise BundleConfigError("Forbidden legacy directory contracts/ exists")


def validate_bundle(docs: dict[str, Any], root: Path | str) -> dict[str, Any]:
    """Validate gateway bundle YAML docs fail-closed and return an enriched bundle."""
    root_path = Path(root).resolve()
    _check_forbidden_paths(root_path)

    for key in _REQUIRED_FILES:
        if key not in docs or not isinstance(docs[key], Mapping):
            raise BundleConfigError(f"Bundle missing required YAML mapping: {key}")

    models_doc = dict(docs["models"])
    pricing_doc = dict(docs["pricing"])
    routes_doc = dict(docs["routes"])
    budgets_doc = dict(docs["budgets"])
    deployments_doc = dict(docs["deployments"])

    # 1. models.yaml
    _forbid_key_recursive(models_doc, "replacement_notice", "models")
    models_list = models_doc.get("models")
    if not isinstance(models_list, list) or not models_list:
        raise BundleConfigError("models.yaml must contain a non-empty 'models' list")

    models_by_id: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(models_list):
        label = f"models[{idx}]"
        if not isinstance(entry, Mapping):
            raise BundleConfigError(f"{label} must be a mapping")
        model_id = _require_non_empty_str(entry, "model_id", label)
        if model_id in models_by_id:
            raise BundleConfigError(f"Duplicate model_id in models.yaml: {model_id!r}")
        _require_non_empty_str(entry, "provider_product_id", label)
        valid_until = _require_non_empty_str(entry, "valid_until", label)
        _parse_iso_utc(valid_until, f"{label}.valid_until")
        aliases = entry.get("approved_aliases")
        if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
            raise BundleConfigError(f"{label}.approved_aliases must be a list of strings")
        _require_non_empty_str(entry, "status", label)
        models_by_id[model_id] = dict(entry)

    # 2. pricing.yaml
    pricing_versions = pricing_doc.get("pricing_versions")
    if not isinstance(pricing_versions, list) or not pricing_versions:
        raise BundleConfigError("pricing.yaml must contain a non-empty 'pricing_versions' list")

    active_versions: list[dict[str, Any]] = []
    for idx, pv in enumerate(pricing_versions):
        label = f"pricing_versions[{idx}]"
        if not isinstance(pv, Mapping):
            raise BundleConfigError(f"{label} must be a mapping")
        _require_non_empty_str(pv, "pricing_version", label)
        status = _require_non_empty_str(pv, "status", label)
        effective_from = _require_non_empty_str(pv, "effective_from", label)
        _parse_iso_utc(effective_from, f"{label}.effective_from")
        _require_non_empty_str(pv, "currency", label)
        pv_models = pv.get("models")
        if not isinstance(pv_models, Mapping):
            raise BundleConfigError(f"{label}.models must be a mapping")
        for mid, price in pv_models.items():
            if not isinstance(price, Mapping):
                raise BundleConfigError(f"{label}.models.{mid} must be a mapping")
            _require_non_negative_number(price, "input_per_1k_usd", f"{label}.models.{mid}")
            _require_non_negative_number(price, "output_per_1k_usd", f"{label}.models.{mid}")
        if status == "active":
            active_versions.append(dict(pv))

    if len(active_versions) != 1:
        raise BundleConfigError(
            f"pricing.yaml must have exactly 1 active pricing version, found {len(active_versions)}"
        )
    active_pricing = active_versions[0]
    missing_models = sorted(set(models_by_id) - set(active_pricing["models"]))
    if missing_models:
        raise BundleConfigError(
            f"Active pricing version {active_pricing['pricing_version']!r} is missing models: {missing_models}"
        )

    # 3. routes.yaml
    if "fallback_destination_prod" not in routes_doc:
        raise BundleConfigError("routes.yaml must explicitly define 'fallback_destination_prod: null'")
    if routes_doc["fallback_destination_prod"] is not None:
        raise BundleConfigError("routes.yaml fallback_destination_prod must be null in P0")

    routes_list = routes_doc.get("routes")
    if not isinstance(routes_list, list) or not routes_list:
        raise BundleConfigError("routes.yaml must contain a non-empty 'routes' list")

    destinations: dict[str, dict[str, Any]] = {}
    route_keys: set[tuple[str, str, str]] = set()
    for idx, route in enumerate(routes_list):
        label = f"routes[{idx}]"
        if not isinstance(route, Mapping):
            raise BundleConfigError(f"{label} must be a mapping")
        tenant_id = _require_non_empty_str(route, "tenant_id", label)
        env = _require_non_empty_str(route, "env", label)
        dest_id = _require_non_empty_str(route, "destination_id", label)
        dest_ref = _require_non_empty_str(route, "destination_ref", label)
        dest_path = _resolve_under_root(root_path, dest_ref, f"{label}.destination_ref")
        dest_doc = _load_yaml_mapping(dest_path, f"{label}.destination_ref")
        if "destination_id" in dest_doc and dest_doc["destination_id"] != dest_id:
            raise BundleConfigError(
                f"{label}.destination_id ({dest_id!r}) does not match {dest_ref} ({dest_doc['destination_id']!r})"
            )
        destinations[dest_id] = dest_doc
        route_keys.add((tenant_id, env, dest_id))

    # 4. budgets.yaml
    budgets_list = budgets_doc.get("budgets")
    if not isinstance(budgets_list, list) or not budgets_list:
        raise BundleConfigError("budgets.yaml must contain a non-empty 'budgets' list")

    budgets_by_id: dict[str, dict[str, Any]] = {}
    for idx, budget in enumerate(budgets_list):
        label = f"budgets[{idx}]"
        if not isinstance(budget, Mapping):
            raise BundleConfigError(f"{label} must be a mapping")
        account_id = _require_non_empty_str(budget, "budget_account_id", label)
        if account_id in budgets_by_id:
            raise BundleConfigError(f"Duplicate budget_account_id in budgets.yaml: {account_id!r}")
        _require_non_empty_str(budget, "tenant_id", label)
        _require_non_empty_str(budget, "agent_id", label)
        _require_non_empty_str(budget, "env", label)
        window = _require_non_empty_str(budget, "window", label)
        if not window.startswith("UTC"):
            raise BundleConfigError(f"{label}.window must start with 'UTC', got {window!r}")
        _require_non_negative_number(budget, "max_cost_usd_per_request", label)
        _require_non_negative_number(budget, "daily_limit_usd", label)
        _require_non_negative_number(budget, "monthly_limit_usd", label)
        budgets_by_id[account_id] = dict(budget)

    # 5. deployments.yaml
    deployments_list = deployments_doc.get("deployments")
    if not isinstance(deployments_list, list) or not deployments_list:
        raise BundleConfigError("deployments.yaml must contain a non-empty 'deployments' list")

    manifests: dict[str, dict[str, Any]] = {}
    schemas: dict[str, dict[str, Any]] = {}
    prompts: dict[str, str] = {}
    seen_active_deployments: set[tuple[str, str, str]] = set()

    for idx, dep in enumerate(deployments_list):
        label = f"deployments[{idx}]"
        if not isinstance(dep, Mapping):
            raise BundleConfigError(f"{label} must be a mapping")
        tenant_id = _require_non_empty_str(dep, "tenant_id", label)
        agent_id = _require_non_empty_str(dep, "agent_id", label)
        env = _require_non_empty_str(dep, "env", label)
        manifest_ref = _require_non_empty_str(dep, "manifest_ref", label)
        expected_hash = _require_non_empty_str(dep, "contract_hash", label)
        dest_id = _require_non_empty_str(dep, "destination_id", label)
        budget_account_id = _require_non_empty_str(dep, "budget_account_id", label)
        status = _require_non_empty_str(dep, "status", label)

        if status == "active":
            dep_key = (tenant_id, agent_id, env)
            if dep_key in seen_active_deployments:
                raise BundleConfigError(f"Duplicate active deployment for {dep_key}")
            seen_active_deployments.add(dep_key)

        if budget_account_id not in budgets_by_id:
            raise BundleConfigError(
                f"{label}.budget_account_id {budget_account_id!r} not found in budgets.yaml"
            )
        if (tenant_id, env, dest_id) not in route_keys:
            raise BundleConfigError(
                f"{label} route {(tenant_id, env, dest_id)} not found in routes.yaml"
            )

        manifest_path = _resolve_under_root(root_path, manifest_ref, f"{label}.manifest_ref")
        try:
            integrity = verify_manifest_integrity(manifest_path, repo_root=root_path)
        except ContractIntegrityError as exc:
            raise BundleConfigError(
                f"{label} manifest integrity check failed for {manifest_ref}: {exc}"
            ) from exc

        actual_hash = integrity["contract_hash"]
        if actual_hash != expected_hash:
            raise BundleConfigError(
                f"{label}.contract_hash mismatch for {manifest_ref}: "
                f"expected {expected_hash}, got {actual_hash}"
            )

        if manifest_ref not in manifests:
            manifest_doc = _load_yaml_mapping(manifest_path, f"{label}.manifest_ref")
            manifests[manifest_ref] = manifest_doc
            prompt_section = manifest_doc.get("prompt", {})
            template_ref = prompt_section.get("template_ref")
            if template_ref and template_ref not in prompts:
                tpath = _resolve_under_root(root_path, template_ref, f"{label}.prompt.template_ref")
                prompts[template_ref] = tpath.read_text(encoding="utf-8")
            schema_ref = prompt_section.get("output_schema_ref")
            if schema_ref and schema_ref not in schemas:
                spath = _resolve_under_root(root_path, schema_ref, f"{label}.prompt.output_schema_ref")
                schemas[schema_ref] = _load_json_mapping(spath, f"{label}.prompt.output_schema_ref")

    core_docs = {
        "models": models_doc,
        "pricing": pricing_doc,
        "routes": routes_doc,
        "budgets": budgets_doc,
        "deployments": deployments_doc,
    }
    return {
        **core_docs,
        "destinations": destinations,
        "manifests": manifests,
        "schemas": schemas,
        "prompts": prompts,
        "active_pricing": active_pricing,
        "deployment_config_hash": deployment_config_hash(core_docs),
        "root": str(root_path),
    }


def load_bundle(root: Path | str) -> dict[str, Any]:
    """Load and fail-closed validate all gateway YAML files under root/gateway."""
    root_path = Path(root).resolve()
    _check_forbidden_paths(root_path)
    gateway_dir = root_path / "gateway"
    docs: dict[str, Any] = {}
    for name in _REQUIRED_FILES:
        path = gateway_dir / f"{name}.yaml"
        if not path.is_file():
            raise BundleConfigError(f"Missing required gateway config file: {path}")
        docs[name] = _load_yaml_mapping(path, f"gateway/{name}.yaml")
    return validate_bundle(docs, root_path)


def get_deployment(
    bundle: Mapping[str, Any],
    tenant_id: str,
    agent_id: str,
    env: str,
    *,
    active_only: bool = True,
) -> dict[str, Any] | None:
    for dep in bundle.get("deployments", {}).get("deployments", []):
        if (
            dep.get("tenant_id") == tenant_id
            and dep.get("agent_id") == agent_id
            and dep.get("env") == env
        ):
            if active_only and dep.get("status") != "active":
                continue
            return dict(dep)
    return None


def get_route(
    bundle: Mapping[str, Any],
    tenant_id: str,
    env: str,
    destination_id: str,
) -> dict[str, Any] | None:
    for route in bundle.get("routes", {}).get("routes", []):
        if (
            route.get("tenant_id") == tenant_id
            and route.get("env") == env
            and route.get("destination_id") == destination_id
        ):
            return dict(route)
    return None


def get_allowed_destinations(
    bundle: Mapping[str, Any],
    tenant_id: str,
    env: str,
) -> list[str]:
    result: list[str] = []
    for route in bundle.get("routes", {}).get("routes", []):
        if route.get("tenant_id") == tenant_id and route.get("env") == env:
            dest_id = route.get("destination_id")
            if dest_id and dest_id not in result:
                result.append(dest_id)
    return result


def get_destination(bundle: Mapping[str, Any], destination_id: str) -> dict[str, Any] | None:
    dest = bundle.get("destinations", {}).get(destination_id)
    return dict(dest) if isinstance(dest, Mapping) else None


def get_model(bundle: Mapping[str, Any], model_id: str) -> dict[str, Any] | None:
    for model in bundle.get("models", {}).get("models", []):
        if model.get("model_id") == model_id:
            return dict(model)
    return None


def get_active_pricing(bundle: Mapping[str, Any]) -> dict[str, Any]:
    active = bundle.get("active_pricing")
    if isinstance(active, Mapping):
        return dict(active)
    for pv in bundle.get("pricing", {}).get("pricing_versions", []):
        if pv.get("status") == "active":
            return dict(pv)
    raise BundleConfigError("No active pricing version found in bundle")


def get_budget_account(bundle: Mapping[str, Any], budget_account_id: str) -> dict[str, Any] | None:
    for budget in bundle.get("budgets", {}).get("budgets", []):
        if budget.get("budget_account_id") == budget_account_id:
            return dict(budget)
    return None


def get_manifest(bundle: Mapping[str, Any], manifest_ref: str) -> dict[str, Any] | None:
    manifest = bundle.get("manifests", {}).get(manifest_ref)
    return dict(manifest) if isinstance(manifest, Mapping) else None


def get_schema(bundle: Mapping[str, Any], schema_ref: str) -> dict[str, Any] | None:
    schema = bundle.get("schemas", {}).get(schema_ref)
    return dict(schema) if isinstance(schema, Mapping) else None


def get_prompt(bundle: Mapping[str, Any], template_ref: str) -> str | None:
    prompt = bundle.get("prompts", {}).get(template_ref)
    return prompt if isinstance(prompt, str) else None
