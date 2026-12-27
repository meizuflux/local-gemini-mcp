"""Configuration loading and validation.

Values are read from the process environment, with an optional ``.env`` file
acting as a *fallback* (real environment variables always win). The file is
parsed with ``python-dotenv`` without mutating ``os.environ``, so deployment
secrets such as ``CLOUDFLARE_API_TOKEN`` never leak into the MCP server process
or commands spawned by ``run_command``.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"

DEFAULT_DENY_GLOBS: tuple[str, ...] = (
    ".env",
    ".env.*",
    ".envrc",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "id_ecdsa",
    "id_ecdsa.*",
    ".git/config",
    "**/.git/config",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".ssh",
    ".ssh/**",
    "**/.ssh",
    "**/.ssh/**",
    "~/.ssh",
    "~/.ssh/**",
)

DEFAULT_LOCAL_PORT = 9000
DEFAULT_MAX_OUTPUT_CHARS = 20_000
DEFAULT_MAX_READ_LINES = 500


class ConfigError(ValueError):
    """Raised when configuration is missing or invalid."""


def read_env_file(path: Path) -> dict[str, str]:
    """Return key/value pairs from a dotenv file (empty if it does not exist)."""
    if not path.is_file():
        return {}
    values = dotenv_values(path)
    return {key: value for key, value in values.items() if value is not None}


def effective_env(
    env_file: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Merge a dotenv file with process env, giving process env precedence."""
    file_values = read_env_file(env_file or DEFAULT_ENV_FILE)
    process_values = dict(os.environ if environ is None else environ)
    return {**file_values, **process_values}


def _parse_bool(raw: str | None, *, name: str, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be a boolean (true/false), got {raw!r}")


def _parse_int(raw: str | None, *, name: str, default: int, minimum: int, maximum: int) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}, got {value}")
    return value


def _split_csv(raw: str | None) -> list[str]:
    if not raw:
        return []
    items = [part.strip() for part in re.split(r"[,\n]", raw)]
    return [item for item in items if item]


_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def _normalize_hostname(raw: str, *, name: str) -> str:
    value = raw.strip().rstrip(".").lower()
    if not _HOSTNAME_RE.fullmatch(value):
        raise ConfigError(f"{name} must be a bare hostname such as mcp.example.com, got {raw!r}")
    return value


@dataclass(frozen=True)
class Settings:
    """Immutable runtime configuration."""

    domain: str
    root_zone: str
    allowed_email: str
    cf_team_domain: str
    cf_access_aud: str
    workspace_root: Path
    tunnel_name: str
    local_port: int
    read_only: bool
    deny_globs: tuple[str, ...]
    allowed_cmd_prefixes: tuple[str, ...]
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS
    audit_log_path: Path = PROJECT_ROOT / "logs" / "audit.jsonl"
    log_level: str = "INFO"
    auto_approve_tools: bool = False

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Settings":
        def get(name: str, default: str = "") -> str:
            value = env.get(name)
            return default if value is None else value

        domain = _normalize_hostname(get("DOMAIN"), name="DOMAIN")
        root_zone = _normalize_hostname(get("ROOT_ZONE"), name="ROOT_ZONE")

        raw_workspace = get("WORKSPACE_ROOT").strip()
        if not raw_workspace:
            raise ConfigError("WORKSPACE_ROOT is required (absolute path to the repository Gemini may access)")
        workspace = Path(raw_workspace).expanduser()
        if not workspace.is_absolute():
            raise ConfigError(f"WORKSPACE_ROOT must be an absolute path, got {raw_workspace!r}")
        try:
            workspace = workspace.resolve(strict=True)
        except OSError as exc:
            raise ConfigError(f"WORKSPACE_ROOT does not exist or cannot be resolved: {raw_workspace!r}") from exc
        if not workspace.is_dir():
            raise ConfigError(f"WORKSPACE_ROOT must be a directory: {workspace}")
        if workspace == Path("/"):
            raise ConfigError("WORKSPACE_ROOT must not be the filesystem root '/'")

        read_only_default = _parse_bool(get("READ_ONLY_DEFAULT"), name="READ_ONLY_DEFAULT", default=False)
        raw_read_only = get("READ_ONLY")
        read_only = (
            _parse_bool(raw_read_only, name="READ_ONLY", default=read_only_default)
            if raw_read_only.strip() != ""
            else read_only_default
        )

        local_port = _parse_int(
            get("LOCAL_PORT"),
            name="LOCAL_PORT",
            default=DEFAULT_LOCAL_PORT,
            minimum=1,
            maximum=65535,
        )
        max_output_chars = _parse_int(
            get("MAX_OUTPUT_CHARS"),
            name="MAX_OUTPUT_CHARS",
            default=DEFAULT_MAX_OUTPUT_CHARS,
            minimum=256,
            maximum=200_000,
        )

        team_raw = get("CF_TEAM_DOMAIN").strip().rstrip("/")
        aud = get("CF_ACCESS_AUD").strip()
        tunnel_name = get("TUNNEL_NAME").strip() or "local-gemini-mcp"
        if not re.fullmatch(r"[A-Za-z0-9._-]+", tunnel_name):
            raise ConfigError("TUNNEL_NAME may contain only letters, digits, dots, underscores, and dashes")

        extra_deny = _split_csv(get("DENY_GLOBS"))
        deny_globs = tuple(dict.fromkeys((*DEFAULT_DENY_GLOBS, *extra_deny)))
        allowed_prefixes = tuple(_split_csv(get("ALLOWED_CMD_PREFIXES")))

        raw_audit_path = get("AUDIT_LOG_PATH").strip() or "logs/audit.jsonl"
        audit_path = Path(raw_audit_path).expanduser()
        if not audit_path.is_absolute():
            audit_path = PROJECT_ROOT / audit_path
        audit_path = audit_path.resolve(strict=False)

        log_level = (get("LOG_LEVEL").strip() or "INFO").upper()
        if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ConfigError(f"LOG_LEVEL must be one of DEBUG/INFO/WARNING/ERROR/CRITICAL, got {log_level!r}")

        auto_approve_tools = _parse_bool(
            get("AUTO_APPROVE_TOOLS"),
            name="AUTO_APPROVE_TOOLS",
            default=False,
        )

        return cls(
            domain=domain,
            root_zone=root_zone,
            allowed_email=get("ALLOWED_EMAIL").strip(),
            cf_team_domain=team_raw,
            cf_access_aud=aud,
            workspace_root=workspace,
            tunnel_name=tunnel_name,
            local_port=local_port,
            read_only=read_only,
            deny_globs=deny_globs,
            allowed_cmd_prefixes=allowed_prefixes,
            max_output_chars=max_output_chars,
            audit_log_path=audit_path,
            log_level=log_level,
            auto_approve_tools=auto_approve_tools,
        )

    @classmethod
    def from_process_env(cls, env_file: Path | None = None) -> "Settings":
        return cls.from_env(effective_env(env_file))

    def validate_for_serving(self, *, insecure_local_dev: bool = False) -> None:
        """Validate the fields required to serve production traffic.

        ``insecure_local_dev`` intentionally relaxes only the identity settings
        (team domain, AUD, allowed email) so the server can be smoke-tested
        before Cloudflare is wired up. It never relaxes workspace validation.
        """
        if insecure_local_dev:
            return

        problems: list[str] = []
        if not self.allowed_email or "@" not in self.allowed_email or any(c.isspace() for c in self.allowed_email):
            problems.append("ALLOWED_EMAIL must be set to the single email address permitted to use this server")
        if not self.cf_team_domain:
            problems.append("CF_TEAM_DOMAIN is required (e.g. https://your-team.cloudflareaccess.com)")
        elif "<" in self.cf_team_domain or ">" in self.cf_team_domain:
            problems.append(
                "CF_TEAM_DOMAIN still contains a placeholder; run scripts/setup_cloudflare.py or set it in .env"
            )
        elif not self.cf_team_domain.startswith("https://") or any(c.isspace() for c in self.cf_team_domain):
            problems.append("CF_TEAM_DOMAIN must be an https:// URL with no trailing slash")
        if not self.cf_access_aud:
            problems.append(
                "CF_ACCESS_AUD is required; run scripts/setup_cloudflare.py to create the Access app and write its AUD"
            )
        if problems:
            raise ConfigError("Invalid configuration:\n - " + "\n - ".join(problems))
