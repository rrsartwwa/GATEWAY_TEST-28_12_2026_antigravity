"""Zero-dependency HS256 JWT verifier and token minting helper."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Callable, Iterable

from gateway.identity import CredentialError, TokenClaims


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _parse_scopes(raw: Any) -> list[str]:
    if isinstance(raw, str):
        return [s for s in raw.split() if s]
    if isinstance(raw, list) and all(isinstance(s, str) for s in raw):
        return list(raw)
    return []


def _parse_allowed_envs(raw: Any) -> list[str]:
    if isinstance(raw, list) and all(isinstance(e, str) for e in raw):
        return list(raw)
    if isinstance(raw, str) and raw.strip():
        return [e for e in raw.split() if e]
    return []


def mint_hs256_token(
    secret: str,
    *,
    sub: str,
    agent_id: str,
    tenant_id: str,
    scopes: Iterable[str],
    allowed_envs: Iterable[str],
    exp_seconds: int = 3600,
    jti: str | None = None,
    extra_claims: dict[str, Any] | None = None,
    now_fn: Callable[[], float] | None = None,
) -> str:
    """Create an HS256-signed JWT matching the gateway's authoritative claim schema."""
    if not secret:
        raise ValueError("JWT secret must be non-empty")
    now = int((now_fn or time.time)())
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": sub,
        "agent_id": agent_id,
        "tenant_id": tenant_id,
        "scope": " ".join(scopes),
        "allowed_envs": list(allowed_envs),
        "iat": now,
        "exp": now + int(exp_seconds),
    }
    if jti is not None:
        payload["jti"] = jti
    if extra_claims:
        payload.update(extra_claims)

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


class HS256TokenVerifier:
    """Stdlib HS256 JWT TokenVerifier with exp/nbf and revocation checks."""

    def __init__(
        self,
        secret: str,
        *,
        revoked_jtis: Iterable[str] = (),
        revoked_subjects: Iterable[str] = (),
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        if not secret:
            raise ValueError("JWT secret must be non-empty")
        self._secret = secret.encode("utf-8")
        self._revoked_jtis = set(revoked_jtis)
        self._revoked_subjects = set(revoked_subjects)
        self._now_fn = now_fn or time.time

    def revoke_jti(self, jti: str) -> None:
        self._revoked_jtis.add(jti)

    def revoke_subject(self, sub: str) -> None:
        self._revoked_subjects.add(sub)

    def verify(self, token: str) -> TokenClaims:
        if not isinstance(token, str) or not token.strip():
            raise CredentialError("invalid_token", "Missing bearer token")
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise CredentialError("invalid_token", "Malformed JWT")
        header_b64, payload_b64, sig_b64 = parts

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        except (ValueError, TypeError):
            raise CredentialError("invalid_token", "Invalid JWT header") from None
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise CredentialError("invalid_token", "Unsupported JWT algorithm")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
        except (ValueError, TypeError):
            raise CredentialError("invalid_token", "Invalid JWT signature encoding") from None
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise CredentialError("invalid_token", "Invalid JWT signature")

        try:
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, TypeError):
            raise CredentialError("invalid_token", "Invalid JWT payload") from None
        if not isinstance(payload, dict):
            raise CredentialError("invalid_token", "JWT payload must be an object")

        now = float(self._now_fn())
        exp = payload.get("exp")
        if exp is None or not isinstance(exp, (int, float)):
            raise CredentialError("credential_revoked_or_expired", "JWT missing numeric exp claim")
        if now >= float(exp):
            raise CredentialError("credential_revoked_or_expired", "JWT is expired")

        nbf = payload.get("nbf")
        if nbf is not None:
            if not isinstance(nbf, (int, float)) or now < float(nbf):
                raise CredentialError("credential_revoked_or_expired", "JWT is not yet valid")

        jti = payload.get("jti")
        if isinstance(jti, str) and jti in self._revoked_jtis:
            raise CredentialError("credential_revoked_or_expired", "JWT jti has been revoked")

        sub = payload.get("sub")
        agent_id = payload.get("agent_id")
        tenant_id = payload.get("tenant_id")
        if not isinstance(sub, str) or not sub or not isinstance(agent_id, str) or not agent_id or not isinstance(tenant_id, str) or not tenant_id:
            raise CredentialError("invalid_token", "JWT missing required identity claims")
        if sub in self._revoked_subjects:
            raise CredentialError("credential_revoked_or_expired", "JWT subject has been revoked")

        scopes = _parse_scopes(payload.get("scope"))
        allowed_envs = _parse_allowed_envs(payload.get("allowed_envs"))
        claimed_env = payload.get("env") if isinstance(payload.get("env"), str) else None

        return TokenClaims(
            sub=sub,
            agent_id=agent_id,
            tenant_id=tenant_id,
            scopes=scopes,
            allowed_envs=allowed_envs,
            revoked=False,
            expired=False,
            claimed_env=claimed_env,
        )
