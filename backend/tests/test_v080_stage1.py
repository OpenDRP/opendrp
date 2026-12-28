"""Regression tests for ExecPlan 049 Stage 1 (v0.8.0 SMB Day-0 & P0 blockers)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import sys
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qs, urlparse

import pytest

from app.core.config import settings
from app.core.outbound import OutboundBlocked
from app.models.user import UserRole
from app.services import oidc_service

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_bootstrap_module():
    path = _REPO_ROOT / "scripts" / "bootstrap_connectors.py"
    spec = importlib.util.spec_from_file_location("bootstrap_connectors_v080", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["bootstrap_connectors_v080"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.asyncio
async def test_oidc_build_authorization_url_unpacks_tuple_and_preserves_query(monkeypatch):
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "opendrp-smb")
    monkeypatch.setattr(settings, "OIDC_SCOPES", "openid email profile")

    with patch.object(
        oidc_service,
        "_validate_outbound_url_async",
        AsyncMock(return_value=("https://idp.example.com/oauth2/authorize?prompt=login", ("93.184.216.34",))),
    ):
        url = await oidc_service.build_oidc_authorization_url(
            {"authorization_endpoint": "https://idp.example.com/oauth2/authorize?prompt=login"},
            state="st-1",
            nonce="nn-1",
            code_challenge="chal-1",
            redirect_uri="https://drp.example.com/login",
        )

    assert not url.startswith("(")
    parsed = urlparse(url)
    assert parsed.scheme == "https"
    assert parsed.netloc == "idp.example.com"
    assert parsed.path == "/oauth2/authorize"
    qs = parse_qs(parsed.query)
    assert qs["prompt"] == ["login"]
    assert qs["client_id"] == ["opendrp-smb"]
    assert qs["state"] == ["st-1"]
    assert qs["nonce"] == ["nn-1"]
    assert qs["code_challenge"] == ["chal-1"]
    assert qs["code_challenge_method"] == ["S256"]


@pytest.mark.asyncio
async def test_oidc_login_start_returns_valid_url_and_blocks_internal_endpoint(client, monkeypatch):
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://idp.example.com")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "opendrp-client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "opendrp-secret")
    monkeypatch.setattr(settings, "OIDC_REDIRECT_URI", "https://drp.example.com/login")

    fake_meta = {
        "authorization_endpoint": "https://idp.example.com/authorize",
        "token_endpoint": "https://idp.example.com/token",
        "jwks_uri": "https://idp.example.com/jwks",
    }
    with (
        patch.object(oidc_service, "discover_oidc_metadata", AsyncMock(return_value=fake_meta)),
        patch.object(
            oidc_service,
            "_validate_outbound_url_async",
            AsyncMock(return_value=("https://idp.example.com/authorize", ("93.184.216.34",))),
        ),
    ):
        resp = await client.get("/api/v1/auth/oidc/login")

    assert resp.status_code == 200
    body = resp.json()
    assert body["authorization_url"].startswith("https://idp.example.com/authorize?")
    assert "('https://" not in body["authorization_url"]
    assert body["state"]

    # Internal SSRF authorization_endpoint must be blocked
    with pytest.raises(OutboundBlocked):
        await oidc_service.build_oidc_authorization_url(
            {"authorization_endpoint": "https://127.0.0.1/authorize"},
            state="st-ssrf",
            nonce="nn-ssrf",
            code_challenge="chal",
            redirect_uri="https://drp.example.com/login",
        )


@pytest.mark.asyncio
async def test_oidc_discover_metadata_and_json_role_map(monkeypatch):
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://idp.example.com")
    monkeypatch.setattr(settings, "OIDC_GROUP_ROLE_MAP", '{"admins": "admin", "analysts": "analyst"}')
    monkeypatch.setattr(settings, "OIDC_DEFAULT_ROLE", "viewer")

    assert oidc_service.resolve_oidc_role({"groups": ["admins"]}) == UserRole.admin
    assert oidc_service.resolve_oidc_role({"roles": ["analysts"]}) == UserRole.analyst
    assert oidc_service.resolve_oidc_role({"groups": ["other"]}) == UserRole.viewer

    fake_resp = MagicMock()
    fake_resp.raise_for_status = MagicMock()
    fake_resp.json.return_value = {
        "issuer": settings.OIDC_ISSUER_URL,
        "authorization_endpoint": "https://idp.example.com/auth",
        "token_endpoint": "https://idp.example.com/token",
    }
    fake_client = AsyncMock()
    fake_client.get = AsyncMock(return_value=fake_resp)
    fake_client.__aenter__ = AsyncMock(return_value=fake_client)
    fake_client.__aexit__ = AsyncMock(return_value=None)

    with (
        patch.object(
            oidc_service,
            "_validate_outbound_url_async",
            AsyncMock(
                return_value=(
                    "https://idp.example.com/.well-known/openid-configuration",
                    ("93.184.216.34",),
                )
            ),
        ),
        patch.object(oidc_service.httpx, "AsyncClient", return_value=fake_client),
    ):
        meta = await oidc_service.discover_oidc_metadata()
    assert meta["authorization_endpoint"] == "https://idp.example.com/auth"


def test_bootstrap_connectors_treats_placeholder_tokens_as_unset(tmp_path: Path):
    mod = _load_bootstrap_module()
    env_file = tmp_path / ".env"
    env_file.write_text(
        "CONNECTOR_TOKEN_DNSTWIST=REPLACE_WITH_TOKEN_FROM_MANAGE_CONNECTOR_TOKENS\n"
        "CONNECTOR_TOKEN_DNS_RDAP=real-existing-token\n",
        encoding="utf-8",
    )

    def _fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if "exec" in cmd:
            env_var = cmd[-1]
            return subprocess.CompletedProcess(
                cmd, 0, stdout=f"  {env_var}=issued-{env_var}\n", stderr=""
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    summary = mod.bootstrap_connectors(
        env_file=env_file,
        connectors=mod.select_connectors(["phishing-dnstwist", "dns-rdap"]),
        apply=True,
        runner=_fake_runner,
    )
    assert summary["issued"] == ["phishing-dnstwist"]
    assert summary["skipped"] == ["dns-rdap"]
    written = env_file.read_text(encoding="utf-8")
    assert "CONNECTOR_TOKEN_DNSTWIST=issued-CONNECTOR_TOKEN_DNSTWIST" in written
    assert "CONNECTOR_TOKEN_DNS_RDAP=real-existing-token" in written


@pytest.mark.asyncio
async def test_oidc_exchange_code_and_verify_id_token_rs256_and_nonce(monkeypatch):
    from datetime import datetime, timedelta, timezone
    import json

    from cryptography.hazmat.primitives.asymmetric import rsa
    import jwt

    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://idp.example.com")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "opendrp-client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "opendrp-secret")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = "k1"

    now = datetime.now(timezone.utc)
    id_token = jwt.encode(
        {
            "sub": "user-1",
            "email": "sso@example.com",
            "email_verified": True,
            "nonce": "nonce-ok",
            "aud": "opendrp-client",
            "iss": "https://idp.example.com",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "k1"},
    )

    token_resp = MagicMock()
    token_resp.raise_for_status = MagicMock()
    token_resp.json.return_value = {"id_token": id_token}

    jwks_resp = MagicMock()
    jwks_resp.raise_for_status = MagicMock()
    jwks_resp.json.return_value = {"keys": [jwk_dict]}

    fake_client = AsyncMock()
    fake_client.post = AsyncMock(return_value=token_resp)
    fake_client.get = AsyncMock(return_value=jwks_resp)
    fake_client.__aenter__ = AsyncMock(return_value=fake_client)
    fake_client.__aexit__ = AsyncMock(return_value=None)

    meta = {
        "issuer": "https://idp.example.com",
        "token_endpoint": "https://idp.example.com/token",
        "jwks_uri": "https://idp.example.com/jwks",
    }

    async def _fake_validate(url: str):
        return url, ("93.184.216.34",)

    with (
        patch.object(oidc_service, "_validate_outbound_url_async", side_effect=_fake_validate),
        patch.object(oidc_service.httpx, "AsyncClient", return_value=fake_client),
    ):
        claims = await oidc_service.exchange_code_and_verify_id_token(
            code="auth-code",
            code_verifier="verifier-123",
            expected_nonce="nonce-ok",
            redirect_uri="https://drp.example.com/login",
            metadata=meta,
        )
        assert claims["email"] == "sso@example.com"

        with pytest.raises(ValueError, match="nonce"):
            await oidc_service.exchange_code_and_verify_id_token(
                code="auth-code",
                code_verifier="verifier-123",
                expected_nonce="wrong-nonce",
                redirect_uri="https://drp.example.com/login",
                metadata=meta,
            )
