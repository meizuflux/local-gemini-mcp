"""Cloudflare Access origin JWT verification and ASGI middleware."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

import jwt
from jwt import PyJWKClient
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

logger = logging.getLogger(__name__)

JWT_HEADER = "cf-access-jwt-assertion"
MAX_TOKEN_LENGTH = 16_384


class AccessAuthError(Exception):
    """Raised when a Cf-Access-Jwt-Assertion token is missing or invalid."""


@dataclass(frozen=True)
class AccessIdentity:
    """Verified identity extracted from a Cloudflare Access application token."""

    email: str | None
    subject: str | None
    claims: Mapping[str, Any]


def _safe_reason(exc: BaseException) -> str:
    """Summarize a verification failure without ever including the token."""
    if isinstance(exc, jwt.ExpiredSignatureError):
        return "token expired"
    if isinstance(exc, jwt.ImmatureSignatureError):
        return "token not yet valid (nbf)"
    if isinstance(exc, jwt.InvalidAudienceError):
        return "audience mismatch"
    if isinstance(exc, jwt.InvalidIssuerError):
        return "issuer mismatch"
    if isinstance(exc, jwt.InvalidSignatureError):
        return "invalid signature"
    if isinstance(exc, jwt.InvalidAlgorithmError):
        return "disallowed algorithm"
    if isinstance(exc, jwt.MissingRequiredClaimError):
        return "missing required claim"
    if isinstance(exc, jwt.PyJWKClientConnectionError):
        return "JWKS fetch failed"
    if isinstance(exc, jwt.PyJWKClientError):
        return "JWK lookup failed"
    if isinstance(exc, jwt.DecodeError):
        return "malformed token"
    return type(exc).__name__


class AccessJWTVerifier:
    """Verify Cloudflare Access ``Cf-Access-Jwt-Assertion`` RS256 JWTs.

    Checks signature against ``{CF_TEAM_DOMAIN}/cdn-cgi/access/certs``, requires
    ``exp``/``nbf``/``iss``/``aud`` claims, enforces RS256, issuer equality, the
    Access application AUD tag, and (when configured) the allowed email claim.
    """

    def __init__(
        self,
        team_domain: str,
        audience: str,
        allowed_email: str | None = None,
        *,
        jwk_client: Any | None = None,
        leeway_seconds: float = 0,
        jwks_timeout: float = 10,
    ):
        normalized = team_domain.strip().rstrip("/")
        if not normalized.startswith("https://"):
            raise ValueError("CF_TEAM_DOMAIN must be an https:// URL")
        if not audience.strip():
            raise ValueError("CF_ACCESS_AUD must be non-empty")
        self.team_domain = normalized
        self.audience = audience.strip()
        self.allowed_email = allowed_email.strip() if allowed_email else None
        self.leeway_seconds = leeway_seconds
        self.jwks_url = f"{self.team_domain}/cdn-cgi/access/certs"
        self._jwk_client = jwk_client or PyJWKClient(
            self.jwks_url,
            cache_keys=True,
            max_cached_keys=16,
            cache_jwk_set=True,
            lifespan=300,
            timeout=jwks_timeout,
        )

    def verify(self, token: str) -> AccessIdentity:
        """Verify ``token`` or raise :class:`AccessAuthError`."""
        if not isinstance(token, str):
            raise AccessAuthError("missing token")
        token = token.strip()
        if not token:
            raise AccessAuthError("missing token")
        if len(token) > MAX_TOKEN_LENGTH:
            raise AccessAuthError("token too large")

        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AccessAuthError("malformed token") from exc
        if header.get("alg") != "RS256":
            raise AccessAuthError("disallowed algorithm (RS256 required)")

        try:
            signing_key = self._jwk_client.get_signing_key_from_jwt(token)
            key = getattr(signing_key, "key", signing_key)
            claims = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.team_domain,
                leeway=self.leeway_seconds,
                options={
                    "require": ["exp", "nbf", "iss", "aud"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
        except AccessAuthError:
            raise
        except Exception as exc:  # PyJWT + JWKS client/network errors -> 401
            raise AccessAuthError(_safe_reason(exc)) from exc

        email = claims.get("email")
        if self.allowed_email:
            if not isinstance(email, str) or email.strip().casefold() != self.allowed_email.casefold():
                raise AccessAuthError("email claim is not allowed")
        subject = claims.get("sub")
        return AccessIdentity(
            email=email if isinstance(email, str) else None,
            subject=subject if isinstance(subject, str) else None,
            claims=claims,
        )


class AccessJWTMiddleware:
    """ASGI middleware enforcing Access JWT auth on every route except ``/healthz``.

    Implemented as a pure ASGI middleware (not BaseHTTPMiddleware) so streaming
    Streamable HTTP responses pass through untouched. Verification runs in a
    worker thread because JWKS fetches are blocking HTTP calls.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        verifier: AccessJWTVerifier,
        exempt_paths: Iterable[str] = ("/healthz",),
    ):
        self.app = app
        self.verifier = verifier
        self.exempt_paths = frozenset(exempt_paths)

    @staticmethod
    def _tokens_from_scope(scope: Scope) -> list[str]:
        values: list[str] = []
        for key, value in scope.get("headers", []):
            if key.lower() == b"cf-access-jwt-assertion":
                values.append(value.decode("latin-1").strip())
        return [value for value in values if value]

    @staticmethod
    async def _send_unauthorized(scope: Scope, receive: Receive, send: Send) -> None:
        response = JSONResponse(
            {"error": "unauthorized", "detail": "Missing or invalid Cloudflare Access JWT."},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
        )
        await response(scope, receive, send)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope_type == "websocket":
            await send({"type": "websocket.close", "code": 1008, "reason": "Unauthorized"})
            return
        if scope_type != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path in self.exempt_paths:
            await self.app(scope, receive, send)
            return

        tokens = self._tokens_from_scope(scope)
        if len(tokens) != 1:
            reason = "missing Cf-Access-Jwt-Assertion header" if not tokens else "multiple JWT headers"
            logger.warning("Access JWT rejected (%s) on %s", reason, path[:120])
            await self._send_unauthorized(scope, receive, send)
            return

        try:
            await asyncio.to_thread(self.verifier.verify, tokens[0])
        except AccessAuthError as exc:
            logger.warning("Access JWT rejected (%s) on %s", str(exc)[:160], path[:120])
            await self._send_unauthorized(scope, receive, send)
            return
        except Exception as exc:  # never leak token material in logs
            logger.warning("Access JWT verification crashed (%s) on %s", type(exc).__name__, path[:120])
            await self._send_unauthorized(scope, receive, send)
            return

        await self.app(scope, receive, send)
