"""Hybrid AI Gateway package."""

from __future__ import annotations

__all__ = [
    "ContractIntegrityError",
    "canonical_json_bytes",
    "contract_hash",
    "normalized_text_sha256",
    "semantic_json_sha256",
    "verify_manifest_integrity",
]


def __getattr__(name: str):
    if name in __all__:
        from gateway import contract

        return getattr(contract, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
