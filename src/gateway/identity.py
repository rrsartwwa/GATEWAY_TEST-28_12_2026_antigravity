"""Identity, token verification, and server-side authorization resolution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

from gateway.config import get_allowed_destinations, get_budget_account, get_deployment


class CredentialError(Exception):
    """Raised for HTTP 401 authentication failures."""

    status_code: int = 401

    def __init__(self, code: str = "credential_revoked_or_expired", detail: str | None = None) -> None:
        self.code = code
        self.detail = detail or code
        super().__init__(self.detail)


class AuthorizationError(Exception):
    """Raised for HTTP 403 authorization failures."""

    status_code: int = 403

    def __init__(self, code: str, detail: str | None = None) -> None:
        self.code = code
        self.detail = detail or code
        super().__init__(self.detail)


@dataclass(frozen=True)
class TokenClaims:
    sub: str
    agent_id: str
    tenant_id: str
    scopes: list[str]
    allowed_envs: list[str]
    revoked: bool = False
    expired: bool = False
    claimed_env: str | None = None


@dataclass(frozen=True)
class Identity:
    subject: str
    agent_id: str
    tenant_id: str
    env: str
    scopes: list[str]
    active_contract_hash: str
    budget_account_id: str
    allowed_destinations: list[str]
    manifest_ref: str


class TokenVerifier(Protocol):
    def verify(self, token: str) -> TokenClaims: ...


class StaticTokenVerifier:
    """In-memory verifier backed by a token map or lookup callable."""

    def __init__(
        self,
        tokens: Mapping[str, TokenClaims] | Callable[[str], TokenClaims | None],
    ) -> None:
        self._tokens = tokens

    def verify(self, token: str) -> TokenClaims:
        if not isinstance(token, str) or not token.strip():
            raise CredentialError("invalid_token", "Missing bearer token")
        raw = token.strip()
        if callable(self._tokens):
            claims = self._tokens(raw)
        else:
            claims = self._tokens.get(raw)
        if claims is None:
            raise CredentialError("invalid_token", "Unknown bearer token")
        if claims.revoked or claims.expired:
            raise CredentialError("credential_revoked_or_expired", "Token is revoked or expired")
        return claims


def _extract_bearer_token(token: str) -> str:
    if not isinstance(token, str) or not token.strip():
        raise CredentialError("invalid_token", "Missing Authorization bearer token")
    stripped = token.strip()
    parts = stripped.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        raw = parts[1].strip()
        if not raw:
            raise CredentialError("invalid_token", "Empty bearer token")
        return raw
    if parts[0].lower() == "bearer" and len(parts) == 1:
        raise CredentialError("invalid_token", "Empty bearer token")
    return stripped


def _get_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def resolve(
    token: str,
    headers: Mapping[str, str],
    endpoint_env: str,
    bundle: Mapping[str, Any],
    verifier: TokenVerifier,
) -> Identity:
    """Resolve and authorize a caller identity using endpoint_env exclusively."""
    raw_token = _extract_bearer_token(token)
    claims = verifier.verify(raw_token)
    if claims.revoked or claims.expired:
        raise CredentialError("credential_revoked_or_expired", "Token is revoked or expired")

    # env comes EXCLUSIVELY from endpoint_env (never claims.claimed_env or headers).
    env = endpoint_env
    if env not in claims.allowed_envs:
        raise AuthorizationError(
            "env_not_allowed",
            f"Token is not authorized for environment {env!r}",
        )

    header_agent_id = _get_header_ci(headers, "X-Agent-ID")
    if header_agent_id is not None and header_agent_id.strip() != claims.agent_id:
        raise AuthorizationError(
            "agent_id_mismatch",
            f"X-Agent-ID {header_agent_id!r} does not match token agent_id {claims.agent_id!r}",
        )

    if "infer:execute" not in claims.scopes:
        raise AuthorizationError("insufficient_scope", "Missing required scope 'infer:execute'")

    deployment = get_deployment(bundle, claims.tenant_id, claims.agent_id, env, active_only=True)
    if deployment is None:
        raise AuthorizationError(
            "contract_not_found",
            f"No active deployment for ({claims.tenant_id}, {claims.agent_id}, {env})",
        )

    budget_account_id = deployment["budget_account_id"]
    if get_budget_account(bundle, budget_account_id) is None:
        raise AuthorizationError(
            "budget_account_not_found",
            f"Budget account {budget_account_id!r} not found",
        )

    allowed_destinations = get_allowed_destinations(bundle, claims.tenant_id, env)
    if not allowed_destinations or deployment["destination_id"] not in allowed_destinations:
        raise AuthorizationError(
            "destination_not_allowed",
            f"Destination {deployment['destination_id']!r} not allowed for ({claims.tenant_id}, {env})",
        )

    return Identity(
        subject=claims.sub,
        agent_id=claims.agent_id,
        tenant_id=claims.tenant_id,
        env=env,
        scopes=list(claims.scopes),
        active_contract_hash=deployment["contract_hash"],
        budget_account_id=budget_account_id,
        allowed_destinations=allowed_destinations,
        manifest_ref=deployment["manifest_ref"],
    )
