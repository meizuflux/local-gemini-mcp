"""Tests for Cloudflare Access RS256 JWT verification and 401 middleware behavior."""

from __future__ import annotations

import asyncio
import logging
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

from local_gemini_mcp.auth import (
    AccessAuthError,
    AccessJWTMiddleware,
    AccessJWTVerifier,
    JWT_HEADER,
)

from conftest import TEST_AUD, TEST_EMAIL, TEST_TEAM_DOMAIN


@pytest.fixture
def verifier(jwk_client) -> AccessJWTVerifier:
    return AccessJWTVerifier(
        TEST_TEAM_DOMAIN,
        TEST_AUD,
        TEST_EMAIL,
        jwk_client=jwk_client,
    )


async def _ok(request):
    return JSONResponse({"ok": True, "path": request.url.path})


def _make_app(verifier: AccessJWTVerifier) -> Starlette:
    return Starlette(
        routes=[
            Route("/mcp", _ok, methods=["GET", "POST"]),
            Route("/other", _ok, methods=["GET"]),
            Route("/healthz", _ok, methods=["GET"]),
        ],
        middleware=[Middleware(AccessJWTMiddleware, verifier=verifier)],
    )


async def _request(app: Starlette, method: str, path: str, **headers) -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
        return await client.request(method, path, headers=headers)


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------


def test_valid_mocked_rs256_token_accepted(verifier, token_factory, jwk_client):
    token = token_factory()
    identity = verifier.verify(token)
    assert identity.email == TEST_EMAIL
    assert identity.subject == "user-123"
    assert identity.claims["aud"] == [TEST_AUD]
    assert jwk_client.calls == 1


def test_email_comparison_is_case_insensitive(verifier, token_factory):
    identity = verifier.verify(token_factory(email="HELLO@MEIZUFLUX.COM"))
    assert identity.email == "HELLO@MEIZUFLUX.COM"


def test_default_jwks_url_and_https_validation():
    v = AccessJWTVerifier(TEST_TEAM_DOMAIN + "/", TEST_AUD, TEST_EMAIL)
    assert v.team_domain == TEST_TEAM_DOMAIN
    assert v.jwks_url == f"{TEST_TEAM_DOMAIN}/cdn-cgi/access/certs"

    with pytest.raises(ValueError, match="https"):
        AccessJWTVerifier("http://insecure.example", TEST_AUD)
    with pytest.raises(ValueError, match="non-empty"):
        AccessJWTVerifier(TEST_TEAM_DOMAIN, "  ")


@pytest.mark.parametrize("missing_claim", ["exp", "nbf", "iss", "aud"])
def test_required_claims_enforced(verifier, token_factory, missing_claim):
    token = token_factory(**{missing_claim: None})
    with pytest.raises(AccessAuthError):
        verifier.verify(token)


def test_expired_and_not_yet_valid_rejected(verifier, token_factory):
    now = int(time.time())
    with pytest.raises(AccessAuthError, match="expired"):
        verifier.verify(token_factory(exp=now - 60, nbf=now - 120, iat=now - 120))
    with pytest.raises(AccessAuthError, match="not yet valid"):
        verifier.verify(token_factory(nbf=now + 600))


def test_wrong_audience_issuer_email_and_signature_rejected(verifier, token_factory, rsa_private_key):
    with pytest.raises(AccessAuthError, match="audience"):
        verifier.verify(token_factory(aud="some-other-app-aud"))
    with pytest.raises(AccessAuthError, match="audience"):
        verifier.verify(token_factory(aud=["other-aud", "another-aud"]))
    with pytest.raises(AccessAuthError, match="issuer"):
        verifier.verify(token_factory(iss="https://attacker.cloudflareaccess.com"))
    with pytest.raises(AccessAuthError, match="email"):
        verifier.verify(token_factory(email="intruder@example.com"))
    with pytest.raises(AccessAuthError, match="email"):
        verifier.verify(token_factory(email=None))

    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(AccessAuthError, match="signature"):
        verifier.verify(token_factory(signing_key=other_key))


def test_non_rs256_algorithms_rejected_before_key_lookup(verifier, token_factory, jwk_client):
    hs_token = token_factory(algorithm="HS256", signing_key="shared-secret-string-that-is-long-enough")
    with pytest.raises(AccessAuthError, match="RS256"):
        verifier.verify(hs_token)
    assert jwk_client.calls == 0

    none_token = token_factory(algorithm="none", signing_key=None)
    with pytest.raises(AccessAuthError, match="RS256"):
        verifier.verify(none_token)
    assert jwk_client.calls == 0


def test_malformed_tampered_and_oversized_tokens_rejected(verifier, token_factory):
    for bad in ["", "   ", "not-a-jwt", "a.b.c", "x" * 20_000]:
        with pytest.raises(AccessAuthError):
            verifier.verify(bad)

    good = token_factory()
    header, payload, signature = good.split(".")
    tampered = f"{header}.{payload[:-2]}AA.{signature}"
    with pytest.raises(AccessAuthError):
        verifier.verify(tampered)


def test_jwks_fetch_failure_becomes_auth_error_without_leaking_token(token_factory):
    class FailingJWKClient:
        def get_signing_key_from_jwt(self, token: str):
            raise jwt.PyJWKClientConnectionError("could not reach JWKS")

    verifier = AccessJWTVerifier(TEST_TEAM_DOMAIN, TEST_AUD, TEST_EMAIL, jwk_client=FailingJWKClient())
    token = token_factory()
    with pytest.raises(AccessAuthError, match="JWKS fetch failed") as excinfo:
        verifier.verify(token)
    assert token not in str(excinfo.value)


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "token_kind",
    ["missing", "garbage", "wrong_aud", "wrong_email", "expired", "wrong_issuer"],
)
def test_middleware_rejects_bad_or_missing_tokens_with_401(verifier, token_factory, token_kind):
    app = _make_app(verifier)
    now = int(time.time())
    header_value = None
    if token_kind == "garbage":
        header_value = "not.a.valid.jwt"
    elif token_kind == "wrong_aud":
        header_value = token_factory(aud="wrong-aud")
    elif token_kind == "wrong_email":
        header_value = token_factory(email="attacker@example.com")
    elif token_kind == "expired":
        header_value = token_factory(exp=now - 10, nbf=now - 20, iat=now - 20)
    elif token_kind == "wrong_issuer":
        header_value = token_factory(iss="https://evil.cloudflareaccess.com")

    headers = {JWT_HEADER: header_value} if header_value else {}
    response = asyncio.run(_request(app, "POST", "/mcp", **headers))
    assert response.status_code == 401
    assert response.json()["error"] == "unauthorized"
    assert response.headers.get("www-authenticate") == "Bearer"


def test_middleware_accepts_valid_rs256_jwt_and_exempts_only_healthz(verifier, token_factory):
    app = _make_app(verifier)
    token = token_factory()

    ok = asyncio.run(_request(app, "POST", "/mcp", **{JWT_HEADER: token}))
    assert ok.status_code == 200
    assert ok.json() == {"ok": True, "path": "/mcp"}

    health = asyncio.run(_request(app, "GET", "/healthz"))
    assert health.status_code == 200

    # Every route except /healthz is protected, including unknown paths.
    other = asyncio.run(_request(app, "GET", "/other"))
    assert other.status_code == 401
    missing = asyncio.run(_request(app, "GET", "/does-not-exist"))
    assert missing.status_code == 401
    health_slash = asyncio.run(_request(app, "GET", "/healthz/"))
    assert health_slash.status_code == 401


def test_middleware_does_not_log_jwt_material(verifier, token_factory, caplog):
    app = _make_app(verifier)
    token = token_factory(aud="wrong-aud")
    with caplog.at_level(logging.WARNING, logger="local_gemini_mcp.auth"):
        response = asyncio.run(_request(app, "POST", "/mcp", **{JWT_HEADER: token}))
    assert response.status_code == 401
    assert token not in caplog.text
    assert token.split(".")[2] not in caplog.text
    assert "audience mismatch" in caplog.text
