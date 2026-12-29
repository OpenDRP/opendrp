"""Generic OIDC / SSO client with Authorization Code + PKCE (Plan 048 / batch-14).

Supports standard OpenID Connect identity providers (Google Workspace,
Microsoft Entra ID, Keycloak, Okta) while preserving local MFA login as
administrator break-glass.
"""

from __future__ import annotations

import asyncio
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
from app.core.outbound import build_pinned_url, ensure_allowed
from app.models.user import UserRole

_OIDC_STATE_TTL_SECONDS = 600
_LOCAL_STATE_MAX_ENTRIES = 1024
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


def _validate_outbound_url(url: str) -> tuple[str, tuple[str, ...]]:
    parsed = urlsplit(url.strip())
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise ValueError("Invalid OIDC URL")
    if settings.APP_ENV == "production" and parsed.scheme != "https":
        raise ValueError("OIDC endpoints must use HTTPS in production")
    addresses = ensure_allowed(parsed.hostname, port=parsed.port, strict=True)
    return url.strip(), addresses


async def _validate_outbound_url_async(url: str) -> tuple[str, tuple[str, ...]]:
    return await asyncio.to_thread(_validate_outbound_url, url)


def oidc_context(redirect_uri: str) -> str:
    payload = [
        (settings.OIDC_ISSUER_URL or "").strip(),
        (settings.OIDC_CLIENT_ID or "").strip(),
        (settings.OIDC_CLIENT_SECRET or "").strip(),
        (settings.OIDC_SCOPES or "").strip(),
        (settings.OIDC_GROUP_ROLE_MAP or "").strip(),
        (settings.OIDC_DEFAULT_ROLE or "").strip(),
        (settings.OIDC_ALLOWED_DOMAINS or "").strip(),
        redirect_uri,
    ]
    return hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode()).hexdigest()


async def store_oidc_state(state: str, *, nonce: str, code_verifier: str,
                           redirect_uri: str | None = None) -> None:
    payload = {"nonce": nonce, "code_verifier": code_verifier}
    if redirect_uri is not None:
        payload["context"] = oidc_context(redirect_uri)
        payload["challenge_at"] = str(time.time())
    await _store_payload("state", state, payload, _OIDC_STATE_TTL_SECONDS)


async def store_oidc_challenge(challenge: str, payload: dict[str, str]) -> None:
    await _store_payload("mfa", challenge, payload, 120)


async def _store_payload(namespace: str, state: str, payload: dict[str, str], ttl: int) -> None:
    key = f"opendrp:oidc:{namespace}:{state}"
    try:
        import redis.asyncio as aioredis

        redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        try:
            await redis.set(key, json.dumps(payload), ex=ttl)
            return
        finally:
            await redis.aclose()
    except Exception:
        pass
    now_mono = time.monotonic()
    expired = [k for k, (exp, _) in _LOCAL_STATE_STORE.items() if exp <= now_mono]
    for k in expired:
        _LOCAL_STATE_STORE.pop(k, None)
    while len(_LOCAL_STATE_STORE) >= _LOCAL_STATE_MAX_ENTRIES:
        oldest_key = next(iter(_LOCAL_STATE_STORE))
        _LOCAL_STATE_STORE.pop(oldest_key, None)
    _LOCAL_STATE_STORE[key] = (now_mono + ttl, payload)


async def consume_oidc_state(state: str) -> dict[str, str] | None:
    """Atomically consume a single-use OIDC state entry."""
    return await _consume_payload("state", state)


async def consume_oidc_challenge(challenge: str) -> dict[str, str] | None:
    return await _consume_payload("mfa", challenge)


async def _consume_payload(namespace: str, state: str) -> dict[str, str] | None:
    if not state or len(state) > 256:
        return None
    key = f"opendrp:oidc:{namespace}:{state}"
    try:
        import redis.asyncio as aioredis

        redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        try:
            raw = await redis.getdel(key)
            if raw:
                parsed = json.loads(raw)
                return parsed if isinstance(parsed, dict) else None
        finally:
            await redis.aclose()
    except Exception:
        pass

    entry = _LOCAL_STATE_STORE.pop(key, None)
    if entry is None:
        return None
    expires_at, payload = entry
    if time.monotonic() > expires_at:
        return None
    return payload


async def discover_oidc_metadata(issuer_url: str | None = None) -> dict[str, Any]:
    issuer = (issuer_url or settings.OIDC_ISSUER_URL or "").strip()
    if not issuer:
        raise ValueError("OIDC_ISSUER_URL is not configured")
    discovery_url, addresses = await _validate_outbound_url_async(
        f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    )
    pinned_url, extra_headers, extensions = build_pinned_url(discovery_url, addresses)
    headers = {"Accept": "application/json", **extra_headers}
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        req_kwargs: dict[str, Any] = {"headers": headers}
        if extensions:
            req_kwargs["extensions"] = extensions
        resp = await client.get(pinned_url, **req_kwargs)
        resp.raise_for_status()
        data = resp.json()
    if not isinstance(data, dict) or not data.get("authorization_endpoint") or not data.get("token_endpoint"):
        raise ValueError("Incomplete OIDC discovery metadata")
    if data.get("issuer") != issuer:
        raise ValueError("OIDC discovery issuer mismatch")
    return data


async def build_oidc_authorization_url(
    metadata: dict[str, Any],
    *,
    state: str,
    nonce: str,
    code_challenge: str,
    redirect_uri: str,
    max_age: int | None = None,
    acr_values: str | None = None,
) -> str:
    auth_endpoint, _ = await _validate_outbound_url_async(
        str(metadata["authorization_endpoint"])
    )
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
            **({"max_age": str(max_age)} if max_age is not None else {}),
            **({"acr_values": acr_values} if acr_values is not None else {}),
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
    if not isinstance(raw_groups, list):
        raw_groups = []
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


def allowed_oidc_domains() -> set[str]:
    """Return normalized lowercase domains from ``OIDC_ALLOWED_DOMAINS``."""
    raw = (settings.OIDC_ALLOWED_DOMAINS or "").strip()
    if not raw:
        return set()
    return {
        part.strip().lower().lstrip("@")
        for part in raw.split(",")
        if part.strip().lstrip("@")
    }


def validate_oidc_email_domain(
    email: str,
    claims: dict[str, Any],
    *,
    is_new_user: bool,
) -> str | None:
    """Validate OIDC email domain and Google Workspace ``hd`` claim.

    Returns ``None`` when permitted, or a human-readable refusal reason.
    """
    allowed = allowed_oidc_domains()
    domain = email.rsplit("@", 1)[-1].strip().lower() if "@" in email else ""
    if not domain:
        return "OIDC account email does not contain a valid domain"

    if allowed:
        if domain not in allowed:
            return f"Email domain '{domain}' is not allowed for OIDC sign-in"
        hosted_domain = str(claims.get("hd") or "").strip().lower()
        if hosted_domain and hosted_domain not in allowed:
            return f"OIDC hosted domain '{hosted_domain}' is not allowed"
        return None

    # Fail closed in production when auto-provisioning new accounts without a domain allowlist.
    if is_new_user and (settings.APP_ENV or "").strip().lower() == "production":
        return (
            "OIDC_ALLOWED_DOMAINS must be configured before auto-provisioning "
            "new accounts in production"
        )
    return None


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
    issuer = (settings.OIDC_ISSUER_URL or "").strip()
    if not issuer or meta.get("issuer") != issuer:
        raise ValueError("OIDC discovery issuer mismatch")
    token_url, token_addrs = await _validate_outbound_url_async(str(meta["token_endpoint"]))
    jwks_url, jwks_addrs = (
        await _validate_outbound_url_async(str(meta["jwks_uri"]))
        if meta.get("jwks_uri")
        else ("", ())
    )

    pinned_token_url, token_extra_hdrs, token_ext = build_pinned_url(token_url, token_addrs)
    pinned_jwks_url, jwks_extra_hdrs, jwks_ext = (
        build_pinned_url(jwks_url, jwks_addrs) if jwks_url else ("", {}, None)
    )

    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        token_kwargs: dict[str, Any] = {
            "data": {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": settings.OIDC_CLIENT_ID.strip(),
                "client_secret": settings.OIDC_CLIENT_SECRET.strip(),
                "code_verifier": code_verifier,
            },
            "headers": {"Accept": "application/json", **token_extra_hdrs},
        }
        if token_ext:
            token_kwargs["extensions"] = token_ext
        token_resp = await client.post(pinned_token_url, **token_kwargs)
        token_resp.raise_for_status()
        token_data = token_resp.json()
        id_token = token_data.get("id_token")
        if not id_token:
            raise ValueError("OIDC token response did not include an id_token")

        if not jwks_url:
            raise ValueError("OIDC metadata missing jwks_uri")
        jwks_kwargs: dict[str, Any] = {
            "headers": {"Accept": "application/json", **jwks_extra_hdrs},
        }
        if jwks_ext:
            jwks_kwargs["extensions"] = jwks_ext
        jwks_resp = await client.get(pinned_jwks_url, **jwks_kwargs)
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
        issuer=issuer,
        options={"require": ["iss", "sub", "aud", "exp", "iat"]},
    )
    audience = claims["aud"]
    if (isinstance(audience, list) and len(audience) > 1 or "azp" in claims):
        if claims.get("azp") != settings.OIDC_CLIENT_ID.strip():
            raise ValueError("OIDC authorized party mismatch")
    if not secrets.compare_digest(str(claims.get("nonce") or ""), expected_nonce):
        raise ValueError("OIDC ID token nonce mismatch")
    return claims
