"""Shared pytest fixtures."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from local_gemini_mcp.config import Settings

TEST_DOMAIN = "mcp.meizuflux.com"
TEST_TEAM_DOMAIN = "https://team-meizuflux.cloudflareaccess.com"
TEST_AUD = "aud-test-123"
TEST_EMAIL = "hello@meizuflux.com"


class FakeJWKClient:
    """Offline stand-in for jwt.PyJWKClient returning one fixed public key."""

    def __init__(self, key: Any):
        self.key = key
        self.calls = 0

    def get_signing_key_from_jwt(self, token: str) -> Any:
        self.calls += 1
        return SimpleNamespace(key=self.key)


@pytest.fixture
def workspace_root(tmp_path: Path) -> Path:
    root = tmp_path / "workspace"
    root.mkdir()
    return root


@pytest.fixture
def make_settings(workspace_root: Path, tmp_path: Path):
    def _make(root: Path | None = None, **overrides: Any) -> Settings:
        ws = root or workspace_root
        env: dict[str, str] = {
            "DOMAIN": TEST_DOMAIN,
            "ROOT_ZONE": "meizuflux.com",
            "ALLOWED_EMAIL": TEST_EMAIL,
            "CF_TEAM_DOMAIN": TEST_TEAM_DOMAIN,
            "CF_ACCESS_AUD": TEST_AUD,
            "WORKSPACE_ROOT": str(ws),
            "TUNNEL_NAME": "local-gemini-mcp",
            "LOCAL_PORT": "9000",
            "READ_ONLY_DEFAULT": "false",
            "READ_ONLY": "",
            "DENY_GLOBS": "",
            "ALLOWED_CMD_PREFIXES": "",
            "MAX_OUTPUT_CHARS": "20000",
            "AUDIT_LOG_PATH": str(tmp_path / "logs" / "audit.jsonl"),
            "LOG_LEVEL": "INFO",
        }
        for key, value in overrides.items():
            env[key] = str(value)
        return Settings.from_env(env)

    return _make


@pytest.fixture
def settings(make_settings) -> Settings:
    return make_settings()


@pytest.fixture(scope="session")
def rsa_private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def rsa_public_key(rsa_private_key):
    return rsa_private_key.public_key()


@pytest.fixture
def jwk_client(rsa_public_key) -> FakeJWKClient:
    return FakeJWKClient(rsa_public_key)


@pytest.fixture
def token_factory(rsa_private_key):
    def _make(
        *,
        algorithm: str = "RS256",
        signing_key: Any = None,
        headers: dict[str, Any] | None = None,
        **overrides: Any,
    ) -> str:
        now = int(time.time())
        payload: dict[str, Any] = {
            "aud": [TEST_AUD],
            "iss": TEST_TEAM_DOMAIN,
            "email": TEST_EMAIL,
            "sub": "user-123",
            "iat": now,
            "nbf": now - 5,
            "exp": now + 3600,
            "type": "app",
        }
        for key, value in overrides.items():
            if value is None:
                payload.pop(key, None)
            else:
                payload[key] = value
        key = None if algorithm == "none" else (signing_key if signing_key is not None else rsa_private_key)
        return jwt.encode(
            payload,
            key,
            algorithm=algorithm,
            headers=headers or {"kid": "test-key-1", "typ": "JWT"},
        )

    return _make


# Keep test import path stable when pytest is launched from any directory.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
