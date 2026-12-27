"""Configuration loading, precedence, and serving validation tests."""

from __future__ import annotations

import os

import pytest

from local_gemini_mcp.__main__ import build_parser
from local_gemini_mcp.config import ConfigError, Settings, effective_env
from local_gemini_mcp.server import BIND_HOST, build_allowed_hosts


def _base_env(workspace_root, **overrides):
    env = {
        "DOMAIN": "mcp.meizuflux.com",
        "ROOT_ZONE": "meizuflux.com",
        "ALLOWED_EMAIL": "hello@meizuflux.com",
        "CF_TEAM_DOMAIN": "https://team-meizuflux.cloudflareaccess.com",
        "CF_ACCESS_AUD": "aud-123",
        "WORKSPACE_ROOT": str(workspace_root),
        "TUNNEL_NAME": "local-gemini-mcp",
        "LOCAL_PORT": "9000",
        "READ_ONLY_DEFAULT": "false",
    }
    env.update({k: str(v) for k, v in overrides.items()})
    return env


def test_defaults_and_port_9000(workspace_root, tmp_path):
    env = _base_env(workspace_root, AUDIT_LOG_PATH=str(tmp_path / "audit.jsonl"))
    settings = Settings.from_env(env)
    assert settings.domain == "mcp.meizuflux.com"
    assert settings.root_zone == "meizuflux.com"
    assert settings.allowed_email == "hello@meizuflux.com"
    assert settings.local_port == 9000
    assert settings.tunnel_name == "local-gemini-mcp"
    assert settings.read_only is False
    assert settings.max_output_chars == 20_000
    assert ".env" in settings.deny_globs and "*.pem" in settings.deny_globs
    assert build_allowed_hosts(settings) == [
        "mcp.meizuflux.com",
        "mcp.meizuflux.com:*",
        "127.0.0.1",
        "127.0.0.1:9000",
        "localhost",
        "localhost:9000",
    ]


def test_read_only_precedence(workspace_root, tmp_path):
    common = {"AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl")}
    # Default only.
    assert Settings.from_env(_base_env(workspace_root, READ_ONLY_DEFAULT="true", **common)).read_only is True
    # Explicit READ_ONLY=false overrides a true default.
    assert (
        Settings.from_env(
            _base_env(workspace_root, READ_ONLY_DEFAULT="true", READ_ONLY="false", **common)
        ).read_only
        is False
    )
    # Explicit READ_ONLY=true overrides a false default.
    assert (
        Settings.from_env(
            _base_env(workspace_root, READ_ONLY_DEFAULT="false", READ_ONLY="true", **common)
        ).read_only
        is True
    )
    # Empty READ_ONLY falls back to default.
    assert (
        Settings.from_env(
            _base_env(workspace_root, READ_ONLY_DEFAULT="true", READ_ONLY="", **common)
        ).read_only
        is True
    )
    with pytest.raises(ConfigError, match="READ_ONLY"):
        Settings.from_env(_base_env(workspace_root, READ_ONLY="maybe", **common))


def test_auto_approve_tools_flag(workspace_root, tmp_path):
    common = {"AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl")}
    assert Settings.from_env(_base_env(workspace_root, **common)).auto_approve_tools is False
    assert (
        Settings.from_env(_base_env(workspace_root, AUTO_APPROVE_TOOLS="true", **common)).auto_approve_tools
        is True
    )
    with pytest.raises(ConfigError, match="AUTO_APPROVE_TOOLS"):
        Settings.from_env(_base_env(workspace_root, AUTO_APPROVE_TOOLS="maybe", **common))


def test_dotenv_file_is_parsed_without_exporting_secrets(workspace_root, tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "DOMAIN=mcp.meizuflux.com",
                "ROOT_ZONE=meizuflux.com",
                "ALLOWED_EMAIL=hello@meizuflux.com",
                'CF_TEAM_DOMAIN="https://<your-team>.cloudflareaccess.com"',
                "CF_ACCESS_AUD=",
                "WORKSPACE_ROOT=" + str(workspace_root),
                "LOCAL_PORT=9000",
                "CLOUDFLARE_API_TOKEN=file-secret-token",
                f"AUDIT_LOG_PATH={tmp_path / 'audit.jsonl'}",
                "ALLOWED_CMD_PREFIXES='git, uv run pytest'",
            ]
        )
        + "\n"
    )
    for key in list(os.environ):
        if key in {
            "DOMAIN", "ROOT_ZONE", "ALLOWED_EMAIL", "CF_TEAM_DOMAIN", "CF_ACCESS_AUD",
            "WORKSPACE_ROOT", "LOCAL_PORT", "CLOUDFLARE_API_TOKEN", "AUDIT_LOG_PATH",
            "ALLOWED_CMD_PREFIXES",
        }:
            monkeypatch.delenv(key, raising=False)

    monkeypatch.setenv("LOCAL_PORT", "9123")  # real environment wins over .env

    mapping = effective_env(env_file)
    assert mapping["CF_TEAM_DOMAIN"] == "https://<your-team>.cloudflareaccess.com"
    assert mapping["CLOUDFLARE_API_TOKEN"] == "file-secret-token"
    assert mapping["LOCAL_PORT"] == "9123"

    settings = Settings.from_process_env(env_file)
    assert settings.local_port == 9123
    assert settings.allowed_cmd_prefixes == ("git", "uv run pytest")
    # Loading settings must not export the Cloudflare token into the server env.
    assert "CLOUDFLARE_API_TOKEN" not in os.environ

    # Placeholder team domain / missing AUD fail production validation clearly...
    with pytest.raises(ConfigError) as excinfo:
        settings.validate_for_serving()
    message = str(excinfo.value)
    assert "CF_TEAM_DOMAIN" in message and "CF_ACCESS_AUD" in message
    # ...but are tolerated for the explicit local-only dev mode.
    settings.validate_for_serving(insecure_local_dev=True)


def test_insecure_flag_is_opt_in_and_bind_host_is_localhost_only():
    parser = build_parser()
    defaults = parser.parse_args([])
    assert defaults.insecure_local_dev is False
    explicit = parser.parse_args(["--insecure-local-dev"])
    assert explicit.insecure_local_dev is True
    assert BIND_HOST == "127.0.0.1"


def test_env_example_uses_requested_placeholders():
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / ".env.example").read_text(encoding="utf-8")
    assert "DOMAIN=mcp.meizuflux.com" in text
    assert "ROOT_ZONE=meizuflux.com" in text
    assert "ALLOWED_EMAIL=hello@meizuflux.com" in text
    assert 'CF_TEAM_DOMAIN="https://<your-team>.cloudflareaccess.com"' in text
    assert "TUNNEL_NAME=local-gemini-mcp" in text
    assert "LOCAL_PORT=9000" in text
    assert "READ_ONLY_DEFAULT=false" in text
    assert "WORKSPACE_ROOT=/absolute/path/to/your/repo" in text


def test_invalid_configuration_messages(workspace_root, tmp_path):
    common = {"AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl")}
    with pytest.raises(ConfigError, match="DOMAIN"):
        Settings.from_env(_base_env(workspace_root, DOMAIN="https://mcp.meizuflux.com/path", **common))
    with pytest.raises(ConfigError, match="LOCAL_PORT"):
        Settings.from_env(_base_env(workspace_root, LOCAL_PORT="70000", **common))
    with pytest.raises(ConfigError, match="WORKSPACE_ROOT"):
        Settings.from_env(_base_env(workspace_root, WORKSPACE_ROOT=str(workspace_root / "missing"), **common))
    with pytest.raises(ConfigError, match="WORKSPACE_ROOT"):
        Settings.from_env(_base_env(workspace_root, WORKSPACE_ROOT="relative/path", **common))
    with pytest.raises(ConfigError, match="WORKSPACE_ROOT"):
        Settings.from_env(_base_env(workspace_root, WORKSPACE_ROOT="/", **common))
    with pytest.raises(ConfigError, match="MAX_OUTPUT_CHARS"):
        Settings.from_env(_base_env(workspace_root, MAX_OUTPUT_CHARS="10", **common))
    with pytest.raises(ConfigError, match="TUNNEL_NAME"):
        Settings.from_env(_base_env(workspace_root, TUNNEL_NAME="bad name", **common))
