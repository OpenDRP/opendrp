"""Generic OIDC / SSO client with Authorization Code + PKCE (Plan 048 / batch-14).

Supports standard OpenID Connect identity providers (Google Workspace,
Microsoft Entra ID, Keycloak, Okta) while preserving local MFA login as
administrator break-glass.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from app.core.config import settings
from app.core.outbound import ensure_allowed
from app.models.user import UserRole

_OIDC_STATE_TTL_SECONDS = 600
_LOCAL_STATE_STORE: dict[str, tuple[float, dict[str, str]]] = {}


def is_oidc_configured() -> bool:
    return bool(
        (settings.OIDC_ISSUER_URL or "").strip()
        and (settings.OIDC_CLIENT_ID or "").strip()
        and (settings.OIDC_CLIENT_SECRET or "").strip()
    )


def generate_pkce_pair() -> tuple[str, str]:
    """Return ``(code_verifier, code_challenge_s256)`` per RFC 7636."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _validate_outbound_url(url: str) -> str:
    parsed = urlsplit(url.strip())
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise ValueError("Invalid OIDC URL")
    if settings.APP_ENV == "production" and parsed.scheme != "https":
        raise ValueError("OIDC endpoints must use HTTPS in production")
    ensure_allowed(parsed.hostname, port=parsed.port)
    return url.strip()


async def store_oidc_state(state: str, *, nonce: str, code_verifier: str) -> None:
    payload = {"nonce": nonce, "code_verifier": code_verifier}
    try:
        import redis.asyncio as aioredis

        redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        try:
            await redis.set(
                f"opendrp:oidc:state:{state}",
                json.dumps(payload),
                ex=_OIDC_STATE_TTL_SECONDS,
            )
            return
        finally:
            await redis.aclose()
    except Exception:
        pass
    _LOCAL_STATE_STORE[state] = (time.monotonic() + _OIDC_STATE_TTL_SECONDS, payload)


async def consume_oidc_state(state: str) -> dict[str, str] | None:
    """Atomically consume a single-use OIDC state entry."""
    if not state or len(state) > 256:
        return None
    try:
        import redis.asyncio as aioredis

        redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        try:
            key = f"opendrp:oidc:state:{state}"
            raw = await redis.get(key)
            await redis.delete(key)
            if raw:
                parsed = json.loads(raw)
                return parsed if isinstance(parsed, dict) else None
        finally:
            await redis.aclose()
    except Exception:
        pass

    entry = _LOCAL_STATE_STORE.pop(state, None)
    if entry is None:
        return None
    expires_at, payload = entry
    if time.monotonic() > expires_at:
        return None
    return payload


async def discover_oidc_metadata(issuer_url: str | None = None) -> dict[str, Any]:
    issuer = (issuer_url or settings.OIDC_ISSUER_URL or "").strip().rstrip("/")
    if not issuer:
        raise ValueError("OIDC_ISSUER_URL is not configured")
    discovery_url = _validate_outbound_url(f"{issuer}/.well-known/openid-configuration")
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        resp = await client.get(discovery_url, headers={"Accept": "application/json"})
        resp.raise_for_status()
        data = resp.json()
    if not isinstance(data, dict) or not data.get("authorization_endpoint") or not data.get("token_endpoint"):
        raise ValueError("Incomplete OIDC discovery metadata")
    return data


def build_oidc_authorization_url(
    metadata: dict[str, Any],
    *,
    state: str,
    nonce: str,
    code_challenge: str,
    redirect_uri: str,
) -> str:
    auth_endpoint = _validate_outbound_url(str(metadata["authorization_endpoint"]))
    params = urlencode(
        {
            "response_type": "code",
            "client_id": settings.OIDC_CLIENT_ID.strip(),
            "redirect_uri": redirect_uri,
            "scope": (settings.OIDC_SCOPES or "openid email profile").strip(),
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    sep = "&" if "?" in auth_endpoint else "?"
    return f"{auth_endpoint}{sep}{params}"


def resolve_oidc_role(claims: dict[str, Any]) -> UserRole:
    """Resolve OpenDRP UserRole from OIDC group/role claims and OIDC_GROUP_ROLE_MAP."""
    raw_map = (settings.OIDC_GROUP_ROLE_MAP or "").strip()
    mapping: dict[str, str] = {}
    if raw_map:
        if raw_map.startswith("{"):
            try:
                parsed = json.loads(raw_map)
                if isinstance(parsed, dict):
                    mapping = {str(k).strip().lower(): str(v).strip().lower() for k, v in parsed.items()}
            except ValueError:
                pass
        else:
            for part in raw_map.split(","):
                if ":" in part:
                    grp, _, role = part.partition(":")
                    if grp.strip() and role.strip():
                        mapping[grp.strip().lower()] = role.strip().lower()

    raw_groups = claims.get("groups") or claims.get("roles") or []
    if isinstance(raw_groups, str):
        raw_groups = [raw_groups]
    groups = {str(g).strip().lower() for g in raw_groups if str(g).strip()}

    precedence = {"admin": 3, "analyst": 2, "viewer": 1}
    best_role: str | None = None
    best_rank = 0
    for grp in groups:
        mapped = mapping.get(grp)
        if mapped in precedence and precedence[mapped] > best_rank:
            best_role = mapped
            best_rank = precedence[mapped]

    if best_role:
        return UserRole(best_role)

    default_role = (settings.OIDC_DEFAULT_ROLE or "viewer").strip().lower()
    if default_role not in {"viewer", "analyst"}:
        default_role = "viewer"
    return UserRole(default_role)


async def exchange_code_and_verify_id_token(
    *,
    code: str,
    code_verifier: str,
    expected_nonce: str,
    redirect_uri: str,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Exchange authorization code with PKCE verifier and verify the OIDC ID token."""
    meta = metadata or await discover_oidc_metadata()
    token_url = _validate_outbound_url(str(meta["token_endpoint"]))
    jwks_url = _validate_outbound_url(str(meta["jwks_uri"])) if meta.get("jwks_uri") else ""

    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        token_resp = await client.post(
            token_url,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": settings.OIDC_CLIENT_ID.strip(),
                "client_secret": settings.OIDC_CLIENT_SECRET.strip(),
                "code_verifier": code_verifier,
            },
            headers={"Accept": "application/json"},
        )
        token_resp.raise_for_status()
        token_data = token_resp.json()
        id_token = token_data.get("id_token")
        if not id_token:
            raise ValueError("OIDC token response did not include an id_token")

        if not jwks_url:
            raise ValueError("OIDC metadata missing jwks_uri")
        jwks_resp = await client.get(jwks_url, headers={"Accept": "application/json"})
        jwks_resp.raise_for_status()
        jwks = jwks_resp.json()

    header = jwt.get_unverified_header(id_token)
    alg = header.get("alg")
    if alg not in {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256"}:
        raise ValueError(f"Unsupported OIDC ID token algorithm: {alg}")

    kid = header.get("kid")
    raw_keys = jwks.get("keys") if isinstance(jwks, dict) else None
    keys: list[Any] = raw_keys if isinstance(raw_keys, list) else []
    selected_jwk = None
    for k in keys:
        if isinstance(k, dict) and (not kid or k.get("kid") == kid):
            selected_jwk = k
            break
    if selected_jwk is None:
        raise ValueError("No matching JWK found for OIDC ID token")

    signing_key = jwt.PyJWK.from_dict(selected_jwk).key
    claims = jwt.decode(
        id_token,
        key=signing_key,
        algorithms=[alg],
        audience=settings.OIDC_CLIENT_ID.strip(),
        issuer=str(meta.get("issuer") or settings.OIDC_ISSUER_URL.strip().rstrip("/")),
    )
    if str(claims.get("nonce") or "") != expected_nonce:
        raise ValueError("OIDC ID token nonce mismatch")
    return claims
