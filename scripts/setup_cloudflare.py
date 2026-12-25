#!/usr/bin/env python3
"""Provision Cloudflare Tunnel, DNS and Access (Managed OAuth) for local-gemini-mcp.

Idempotent, end-to-end setup used once (and safe to re-run after config changes):

  1. Loads ``.env`` (real environment variables take precedence) and discovers the
     zone + account from ``ROOT_ZONE`` (GET /zones?name=...), so no account-list
     permission is needed.
  2. Discovers the Zero Trust team domain when ``CF_TEAM_DOMAIN`` is missing or
     still the ``https://<your-team>.cloudflareaccess.com`` placeholder.
  3. Pre-flights existing DNS records at ``DOMAIN`` (never deletes conflicting
     A/AAAA/other records; aborts with remediation instructions instead).
  4. Ensures a remotely-managed Cloudflare Tunnel named ``TUNNEL_NAME`` exists,
     using Wrangler (``npx --yes wrangler tunnel list`` / ``tunnel create``) and
     resolves its ``tunnel_id`` through the API.
  5. Reconciles the remote tunnel ingress configuration (PUT replaces ingress):
     ``DOMAIN -> http://127.0.0.1:LOCAL_PORT`` plus a catch-all ``http_status:404``.
  6. Reconciles a proxied CNAME ``DOMAIN -> <tunnel_id>.cfargotunnel.com`` (TTL auto).
  7. Reconciles a self-hosted Access application with Managed OAuth enabled,
     Dynamic Client Registration enabled, the six official Google/Gemini OAuth
     redirect URI patterns allowlisted (plus any extra URIs already present),
     and exactly one allow policy for ``ALLOWED_EMAIL`` (case-insensitive).
     Current Cloudflare docs recommend reusable policies referenced from the
     app's ``policies`` array; app-scoped ``/access/apps/{app_id}/policies``
     endpoints are deprecated and are not used here.
  8. Writes discovered ``CF_TEAM_DOMAIN``, the app's ``CF_ACCESS_AUD`` and the
     non-secret ``CLOUDFLARE_ACCOUNT_ID`` (needed by Wrangler tunnel commands)
     into the env file atomically, preserving comments and unrelated lines.

The API token is never printed or logged. ``.env.example`` documents the variables.

Required API token permissions (Cloudflare dashboard -> My Profile -> API Tokens):

  Zone     | Zone                                                      | Read   (Zone:Read)
  Zone     | DNS                                                       | Edit   (DNS:Edit)
  Account  | Cloudflare Tunnel                                         | Edit   (Account Cloudflare Tunnel:Edit)
  Account  | Access: Apps and Policies                                 | Edit   (Account Access: Apps and Policies:Edit)
  Account  | Access: Organizations, Identity Providers, and Groups     | Read   (needed only to auto-discover CF_TEAM_DOMAIN)

Resources: Zone Resources -> Include -> Specific zone -> ROOT_ZONE, and
Account Resources -> Include -> Specific account -> the account that owns the zone.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence, TextIO
from urllib.parse import urlencode, urlsplit

import httpx
from dotenv import dotenv_values

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"
API_BASE_URL = "https://api.cloudflare.com/client/v4"
TOKEN_DASHBOARD_URL = "https://dash.cloudflare.com/profile/api-tokens"
USER_AGENT = "local-gemini-mcp-setup/1.0"

DEFAULT_DOMAIN = "mcp.meizuflux.com"
DEFAULT_ROOT_ZONE = "meizuflux.com"
DEFAULT_ALLOWED_EMAIL = "hello@meizuflux.com"
DEFAULT_TUNNEL_NAME = "local-gemini-mcp"
DEFAULT_LOCAL_PORT = 9000

APP_TYPE = "self_hosted"
APP_SESSION_DURATION = "24h"

# Official Google Connected Apps / Gemini OAuth redirect URIs
# (https://developers.google.com/connected-apps/mcp/oauth). Gemini's Dynamic
# Client Registration sends all six; Cloudflare Access rejects the registration
# unless every one is allowlisted (wildcards after the trailing slash are
# supported by Access Managed OAuth).
GEMINI_REDIRECT_URIS: tuple[str, ...] = (
    "https://oauth-redirect.googleusercontent.com/r/*",
    "https://oauth-redirect-sandbox.googleusercontent.com/r/*",
    "https://oauth-redirect-test.googleusercontent.com/r/*",
    "https://oauth-redirect.googleusercontent.com/a/*",
    "https://oauth-redirect-sandbox.googleusercontent.com/a/*",
    "https://oauth-redirect-test.googleusercontent.com/a/*",
)

# Cloudflare error codes that indicate authentication/authorization problems.
# 403 is always treated as a permission problem; 401 / these codes are treated
# as auth errors (which may still mean a missing permission or wrong account id).
AUTH_ERROR_CODES = frozenset({10000, 9103, 9104, 9106, 9107, 9109, 6111})

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
BEARER_HEADER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)\S+")
BEARER_WORD_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")

ENV_LINE_RE = re.compile(
    r"^(?P<lead>\s*(?:export\s+)?)(?P<key>[A-Za-z_][A-Za-z0-9_]*)(?P<sep>\s*=\s*)(?P<rest>.*)$"
)
ENV_PLAIN_VALUE_RE = re.compile(r"^[A-Za-z0-9_./:@?&=%+\-]+$")
HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
TUNNEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")
UUID_TOKEN_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
WRANGLER_AUTH_HINT = (
    "Wrangler tunnel commands require API token authentication (not `wrangler login`):\n"
    "  - API token permission: Account → Cloudflare Tunnel → Edit\n"
    "  - CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID must be set (this script passes both\n"
    "    to the Wrangler subprocess automatically when it runs `npx --yes wrangler ...`).\n"
    "If Node.js is missing, install it (for example: `brew install node`) and re-run."
)
TEAM_DOMAIN_MANUAL_HINT = (
    "Manual alternative for CF_TEAM_DOMAIN: open the Cloudflare dashboard -> Zero Trust ->\n"
    "Settings -> Team name and domain (older UI: Zero Trust -> Settings -> Custom pages ->\n"
    "Team domain), copy the team domain, and set e.g.\n"
    "CF_TEAM_DOMAIN=https://<your-team>.cloudflareaccess.com (with your real team name, no\n"
    "trailing slash) in your .env, then re-run this script."
)
LEGACY_POLICY_WRITABLE_FIELDS = (
    "session_duration",
    "approval_required",
    "approval_groups",
    "isolation_required",
    "purpose_justification_required",
    "purpose_justification_prompt",
    "mfa_config",
    "connection_rules",
)


# ---------------------------------------------------------------------------
# Errors and token permissions
# ---------------------------------------------------------------------------


class SetupError(Exception):
    """User-facing failure. Printed without a traceback; non-zero exit."""


class ConfigError(SetupError):
    """Invalid configuration, missing env file, or unusable CLI arguments."""


class DNSConflictError(SetupError):
    """Non-CNAME DNS records exist at DOMAIN and block the required CNAME."""


@dataclass(frozen=True)
class TokenPermission:
    key: str
    dashboard: str
    api_names: tuple[str, ...]
    resource: str


PERM_ZONE_READ = TokenPermission(
    key="Zone:Read",
    dashboard="Zone → Zone → Read",
    api_names=("Zone Read", "Zone Zone Read"),
    resource="Zone",
)
PERM_DNS_EDIT = TokenPermission(
    key="DNS:Edit",
    dashboard="Zone → DNS → Edit",
    api_names=("DNS Write", "DNS Read for lookups"),
    resource="Zone",
)
PERM_TUNNEL_EDIT = TokenPermission(
    key="Account Cloudflare Tunnel:Edit",
    dashboard="Account → Cloudflare Tunnel → Edit",
    api_names=(
        "Cloudflare Tunnel Write",
        "Cloudflare One Connectors Write",
        "Cloudflare One Connector: cloudflared Write",
    ),
    resource="Account",
)
PERM_ACCESS_APPS = TokenPermission(
    key="Account Access: Apps and Policies:Edit",
    dashboard="Account → Access: Apps and Policies → Edit",
    api_names=(
        "Access: Apps and Policies Write",
        "Access: Apps Write + Access: Policies Write",
        "Zero Trust Write",
    ),
    resource="Account",
)
PERM_ACCESS_ORGS_READ = TokenPermission(
    key="Access: Organizations, Identity Providers, and Groups:Read",
    dashboard="Account → Access: Organizations, Identity Providers, and Groups → Read",
    api_names=(
        "Access: Organizations, Identity Providers, and Groups Read",
        "Access: Organizations Read",
        "Zero Trust Read",
    ),
    resource="Account",
)

TOKEN_CHECKLIST: tuple[tuple[TokenPermission, str, str, str], ...] = (
    (PERM_ZONE_READ, "Zone", "Zone", "Read"),
    (PERM_DNS_EDIT, "Zone", "DNS", "Edit"),
    (PERM_TUNNEL_EDIT, "Account", "Cloudflare Tunnel", "Edit"),
    (PERM_ACCESS_APPS, "Account", "Access: Apps and Policies", "Edit"),
    (
        PERM_ACCESS_ORGS_READ,
        "Account",
        "Access: Organizations, Identity Providers, and Groups",
        "Read",
    ),
)


def _permission_checklist_lines(
    *, zone: str | None, account: str | None, indent: str = "      "
) -> list[str]:
    zone_label = zone or "<your zone>"
    if account:
        account_label = account
    elif zone:
        account_label = f"<the account that owns zone {zone}>"
    else:
        account_label = "<your account>"
    lines: list[str] = []
    for perm, scope, group, level in TOKEN_CHECKLIST:
        note = "  (only needed to auto-discover CF_TEAM_DOMAIN)" if perm is PERM_ACCESS_ORGS_READ else ""
        lines.append(f"{indent}{scope:<7} | {group:<57} | {level:<5} -> {perm.key}{note}")
    lines.append(f"{indent}Zone Resources:    Include → Specific zone → {zone_label}")
    lines.append(f"{indent}Account Resources: Include → Specific account → {account_label}")
    lines.append(
        f"{indent}Current API docs name these groups: Zone Read; DNS Write; Cloudflare Tunnel Write "
        "(or Cloudflare One Connectors Write / Cloudflare One Connector: cloudflared Write); "
        "Access: Apps and Policies Write; Access: Organizations, Identity Providers, and Groups Read "
        "(or Access: Organizations Read)."
    )
    return lines


def format_token_checklist(
    *, zone: str | None = None, account: str | None = None, indent: str = "  "
) -> str:
    """Standalone checklist for messages that are not tied to one API error."""

    lines = [
        f"{indent}Create/edit the token at {TOKEN_DASHBOARD_URL}",
        f"{indent}(My Profile → API Tokens → Create Token → Create Custom Token, or edit the existing token).",
        f"{indent}Permissions to add:",
    ]
    lines.extend(_permission_checklist_lines(zone=zone, account=account, indent=indent + "  "))
    return "\n".join(lines)


class CloudflareAPIError(SetupError):
    """Cloudflare API or transport failure with actionable formatting."""

    def __init__(
        self,
        *,
        summary: str,
        method: str,
        path: str,
        status_code: int | None = None,
        errors: Sequence[Mapping[str, Any]] | None = None,
        messages: Sequence[Mapping[str, Any]] | None = None,
        permission: TokenPermission | None = None,
        kind: str = "api",
        zone: str | None = None,
        account: str | None = None,
        manual_hint: str | None = None,
    ) -> None:
        self.summary = summary
        self.method = method
        self.path = path
        self.status_code = status_code
        self.errors = [dict(item) for item in (errors or [])]
        self.messages = [dict(item) for item in (messages or [])]
        self.permission = permission
        self.kind = kind
        self.zone = zone
        self.account = account
        self.manual_hint = manual_hint
        super().__init__(self.format())

    def format(self) -> str:
        lines = [self.summary]
        if self.errors:
            lines.append("Cloudflare API errors:")
            for item in self.errors:
                code = item.get("code")
                message = str(item.get("message") or "").strip() or "(no message)"
                line = f"  - [{code}] {message}" if code is not None else f"  - {message}"
                source = item.get("source")
                if isinstance(source, dict) and source.get("pointer"):
                    line += f" (source: {source['pointer']})"
                lines.append(line)
        for item in self.messages:
            text = str(item.get("message") or "").strip()
            if text:
                lines.append(f"  info: {text}")
        if self.kind == "network" and self.errors:
            lines.append("Check your network connection / proxy and try again.")

        if self.kind in ("permission", "auth") and self.permission is not None:
            lines.append("")
            if self.kind == "permission":
                lines.append(f"Missing permission for this operation: {self.permission.key}")
                lines.append(f"  Dashboard permission: {self.permission.dashboard}")
                lines.append(f"  API permission group(s): {', '.join(self.permission.api_names)}")
                resource_value = (
                    self.account if self.permission.resource == "Account" else (self.zone or "<zone>")
                )
                lines.append(f"  Resource: {self.permission.resource} → {resource_value}")
            else:
                lines.append(
                    f"Cloudflare rejected the token for this call. The operation needs "
                    f"{self.permission.key} ({self.permission.dashboard})."
                )
            lines.append("")
            lines.append("How to fix:")
            lines.append(f"  1. Open {TOKEN_DASHBOARD_URL}")
            lines.append(
                "  2. My Profile → API Tokens → Create Token → Create Custom Token "
                "(or edit the existing token)."
            )
            lines.append("  3. Add the permissions below (exact missing permission is listed above):")
            lines.extend(_permission_checklist_lines(zone=self.zone, account=self.account, indent="       "))
            lines.append(
                "  4. Save, update CLOUDFLARE_API_TOKEN in your shell or .env, and re-run this script."
            )
            if self.kind == "auth":
                lines.append(
                    "  Note: Cloudflare can return HTTP 401 or error 10000/9109 for an invalid or expired "
                    "token, a mismatched account/zone ID, or missing permissions. Verify the token value, "
                    "CLOUDFLARE_ACCOUNT_ID / CLOUDFLARE_ZONE_ID overrides, and the resources above."
                )
            if self.manual_hint:
                lines.append("")
                lines.append(self.manual_hint)
        elif self.kind == "validation":
            lines.append(
                "This is a request/schema error (not a token-permission problem): check the field values "
                "or Cloudflare dashboard state described above, then re-run."
            )
        if self.manual_hint and self.kind not in ("permission", "auth"):
            lines.append("")
            lines.append(self.manual_hint)
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Redaction / small utilities
# ---------------------------------------------------------------------------


def redact(text: str, token: str | None = None) -> str:
    """Remove bearer tokens and any occurrence of the API token from text."""

    if not text:
        return text
    cleaned = BEARER_HEADER_RE.sub(r"\1[REDACTED]", text)
    cleaned = BEARER_WORD_RE.sub(r"\1[REDACTED]", cleaned)
    if token:
        cleaned = cleaned.replace(token, "[REDACTED]")
    return cleaned


def _snippet(text: str, limit: int = 400) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1] + "…"


def _display_path(path: str, params: Mapping[str, Any] | None = None) -> str:
    if not params:
        return path
    filtered = {k: v for k, v in params.items() if v is not None}
    if not filtered:
        return path
    return f"{path}?{urlencode(filtered, doseq=True)}"


def _account_label(zone: "ZoneInfo | None", override: str | None = None) -> str | None:
    if zone is not None:
        if zone.account_name:
            return f"{zone.account_name} ({zone.account_id})"
        return zone.account_id
    return override


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Config:
    env_file: Path
    domain: str
    root_zone: str
    allowed_email: str
    team_domain: str | None
    team_domain_raw: str
    team_domain_is_placeholder: bool
    access_aud: str
    api_token: str = field(repr=False)
    tunnel_name: str = DEFAULT_TUNNEL_NAME
    local_port: int = DEFAULT_LOCAL_PORT
    account_id_override: str | None = None
    zone_id_override: str | None = None

    @property
    def service_url(self) -> str:
        return f"http://127.0.0.1:{self.local_port}"

    @property
    def mcp_url(self) -> str:
        return f"https://{self.domain}/mcp"

    @property
    def app_name(self) -> str:
        return f"Gemini MCP - {self.domain}"

    @property
    def policy_name(self) -> str:
        return f"Allow {self.allowed_email}"

    @property
    def tunnel_target(self) -> str:
        return "<tunnel_id>.cfargotunnel.com"


def _read_env_file(env_file: Path) -> dict[str, str]:
    if not env_file.is_file():
        return {}
    try:
        raw = dotenv_values(env_file)
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Could not read env file {env_file}: {exc}") from exc
    return {key: value for key, value in raw.items() if isinstance(value, str)}


def is_placeholder_team_domain(raw: str | None) -> bool:
    value = (raw or "").strip()
    if not value:
        return True
    lowered = value.lower()
    if "<" in value or ">" in value:
        return True
    return any(marker in lowered for marker in ("your-team", "your_team", "yourteam"))


def normalize_team_domain(raw: str) -> str:
    """Normalize a team domain to ``https://host`` with no trailing slash."""

    value = (raw or "").strip()
    if not value:
        raise ConfigError("CF_TEAM_DOMAIN is empty; expected e.g. https://myteam.cloudflareaccess.com.")
    if is_placeholder_team_domain(value):
        raise ConfigError(
            f"CF_TEAM_DOMAIN is still a placeholder ({value!r}); set your real team domain "
            "or leave it blank so the script can discover it."
        )
    candidate = value if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value) else f"https://{value}"
    parts = urlsplit(candidate)
    if parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ConfigError(
            f"CF_TEAM_DOMAIN must be just your Zero Trust team domain (e.g. "
            f"https://myteam.cloudflareaccess.com) with no path, query, or trailing components, got {raw!r}."
        )
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host or not HOSTNAME_RE.fullmatch(host):
        raise ConfigError(
            f"CF_TEAM_DOMAIN must be an https:// URL whose host is your Zero Trust team domain "
            f"(e.g. https://myteam.cloudflareaccess.com), got {raw!r}."
        )
    return f"https://{host}"


def _clean_hostname(value: str, *, name: str) -> str:
    cleaned = (value or "").strip().lower().rstrip(".")
    if not cleaned:
        raise ConfigError(f"{name} is empty.")
    if (
        "://" in cleaned
        or "/" in cleaned
        or any(ch.isspace() for ch in cleaned)
        or "<" in cleaned
        or ">" in cleaned
        or not HOSTNAME_RE.fullmatch(cleaned)
    ):
        raise ConfigError(
            f"{name} must be a bare hostname such as mcp.meizuflux.com (no scheme, path, or placeholder), "
            f"got {value!r}."
        )
    return cleaned


def _clean_email(value: str) -> str:
    cleaned = (value or "").strip()
    if not EMAIL_RE.fullmatch(cleaned):
        raise ConfigError(
            f"ALLOWED_EMAIL must be a single email address such as hello@meizuflux.com, got {value!r}."
        )
    return cleaned


def load_config(env_file: Path, environ: Mapping[str, str] | None = None) -> Config:
    """Load config from ``env_file`` with real environment variables taking precedence."""

    env_file = Path(env_file).expanduser()
    file_values = _read_env_file(env_file)
    real_env: Mapping[str, str] = os.environ if environ is None else environ

    def get(key: str, default: str = "") -> str:
        if key in real_env:
            return str(real_env[key])
        if key in file_values:
            return file_values[key]
        return default

    domain = _clean_hostname(get("DOMAIN", DEFAULT_DOMAIN), name="DOMAIN")
    root_zone = _clean_hostname(get("ROOT_ZONE", DEFAULT_ROOT_ZONE), name="ROOT_ZONE")
    if domain != root_zone and not domain.endswith("." + root_zone):
        raise ConfigError(
            f"DOMAIN={domain} is not inside ROOT_ZONE={root_zone}. Fix DOMAIN or ROOT_ZONE in {env_file}."
        )
    allowed_email = _clean_email(get("ALLOWED_EMAIL", DEFAULT_ALLOWED_EMAIL))

    team_raw = get("CF_TEAM_DOMAIN", "").strip()
    team_placeholder = is_placeholder_team_domain(team_raw)
    team_domain = None if team_placeholder else normalize_team_domain(team_raw)

    tunnel_name = get("TUNNEL_NAME", DEFAULT_TUNNEL_NAME).strip() or DEFAULT_TUNNEL_NAME
    if not TUNNEL_NAME_RE.fullmatch(tunnel_name):
        raise ConfigError(
            f"TUNNEL_NAME={tunnel_name!r} is invalid; use letters, digits, '.', '_' or '-', "
            "starting with a letter or digit (no spaces or leading dash)."
        )

    raw_port = get("LOCAL_PORT", str(DEFAULT_LOCAL_PORT)).strip() or str(DEFAULT_LOCAL_PORT)
    try:
        local_port = int(raw_port, 10)
    except ValueError as exc:
        raise ConfigError(f"LOCAL_PORT={raw_port!r} is not a valid TCP port (1-65535).") from exc
    if not 1 <= local_port <= 65535:
        raise ConfigError(f"LOCAL_PORT={raw_port!r} is not a valid TCP port (1-65535).")

    def optional(key: str) -> str | None:
        value = get(key, "").strip()
        return value or None

    return Config(
        env_file=env_file,
        domain=domain,
        root_zone=root_zone,
        allowed_email=allowed_email,
        team_domain=team_domain,
        team_domain_raw=team_raw,
        team_domain_is_placeholder=team_placeholder,
        access_aud=get("CF_ACCESS_AUD", "").strip(),
        api_token=get("CLOUDFLARE_API_TOKEN", "").strip(),
        tunnel_name=tunnel_name,
        local_port=local_port,
        account_id_override=optional("CLOUDFLARE_ACCOUNT_ID"),
        zone_id_override=optional("CLOUDFLARE_ZONE_ID"),
    )


# ---------------------------------------------------------------------------
# .env writing (comments/order preserved, atomic replace)
# ---------------------------------------------------------------------------


def _split_inline_comment(rest: str) -> tuple[str, str]:
    """Split ``value  # comment`` while respecting quoted values."""

    in_single = False
    in_double = False
    escaped = False
    for index, char in enumerate(rest):
        if escaped:
            escaped = False
            continue
        if char == "\\" and in_double:
            escaped = True
            continue
        if char == "'" and not in_double:
            in_single = not in_single
            continue
        if char == '"' and not in_single:
            in_double = not in_double
            continue
        if char == "#" and not in_single and not in_double and (index == 0 or rest[index - 1].isspace()):
            start = index
            while start > 0 and rest[start - 1] in " \t":
                start -= 1
            return rest[:start], rest[start:]
    return rest, ""


def format_env_value(value: str) -> str:
    value = str(value).strip()
    if any(char in value for char in ("\n", "\r", "\x00")):
        raise ConfigError("Refusing to write a multi-line value to .env.")
    if not value:
        return ""
    if ENV_PLAIN_VALUE_RE.fullmatch(value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def update_env_file(path: Path, updates: Mapping[str, str]) -> bool:
    """Update keys in ``path`` atomically, preserving comments/ordering.

    Returns True when the file changed, False when every key already had the
    requested value. Only the keys in ``updates`` are touched.
    """

    path = Path(path)
    if not path.exists():
        raise SetupError(
            f"Env file not found: {path}. Create it first (for example: cp .env.example .env) "
            "or pass --env-file PATH."
        )
    if path.is_dir():
        raise SetupError(f"Env file path is a directory: {path}")
    try:
        original_text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SetupError(f"Could not read env file {path}: {exc}") from exc

    newline = "\r\n" if "\r\n" in original_text else "\n"
    lines = original_text.splitlines()
    formatted = {key: format_env_value(value) for key, value in updates.items()}
    remaining = dict(formatted)
    out_lines: list[str] = []
    changed = False

    for line in lines:
        match = ENV_LINE_RE.match(line)
        if match and match.group("key") in formatted:
            key = match.group("key")
            _, comment = _split_inline_comment(match.group("rest"))
            new_line = f"{match.group('lead')}{key}{match.group('sep')}{formatted[key]}{comment}"
            if new_line != line:
                changed = True
            out_lines.append(new_line)
            remaining.pop(key, None)
        else:
            out_lines.append(line)

    if remaining:
        for key, value in remaining.items():
            out_lines.append(f"{key}={value}")
        changed = True

    if not changed:
        return False

    new_text = newline.join(out_lines)
    if out_lines:
        new_text += newline

    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(new_text)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(tmp_path, path.stat().st_mode & 0o777)
        except OSError:
            pass
        os.replace(tmp_path, path)
        tmp_path = None
        try:
            dir_fd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except OSError as exc:
        raise SetupError(f"Could not write env file {path}: {exc}") from exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return True


def ensure_env_file_writable(path: Path) -> None:
    if not path.exists():
        raise ConfigError(
            f"Env file not found: {path}. Create it first with `cp .env.example .env` "
            "or pass --env-file PATH."
        )
    if not path.is_file():
        raise ConfigError(f"Env file path is not a regular file: {path}")
    if not os.access(path, os.W_OK):
        raise ConfigError(f"Env file is not writable: {path}")
    if not os.access(path.parent, os.W_OK):
        raise ConfigError(f"Env file directory is not writable: {path.parent}")


# ---------------------------------------------------------------------------
# Cloudflare API client
# ---------------------------------------------------------------------------


class CloudflareClient:
    """Thin synchronous Cloudflare v4 client using httpx.

    ``transport`` can be an ``httpx.MockTransport`` for tests.
    """

    def __init__(
        self,
        token: str,
        *,
        transport: httpx.BaseTransport | None = None,
        base_url: str = API_BASE_URL,
        timeout: float = 30.0,
    ) -> None:
        if not token:
            raise ValueError("CloudflareClient requires a non-empty API token")
        self._token = token
        self._base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            transport=transport,
            timeout=httpx.Timeout(timeout),
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
            follow_redirects=False,
        )

    def __repr__(self) -> str:  # never expose the token
        return f"CloudflareClient(base_url={self._base_url!r})"

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "CloudflareClient":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _url(self, path: str) -> str:
        return f"{self._base_url}/{path.lstrip('/')}"

    def _sanitize_items(self, items: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
        cleaned: list[dict[str, Any]] = []
        for item in items:
            entry = dict(item)
            if "message" in entry:
                entry["message"] = redact(str(entry["message"]), self._token)
            cleaned.append(entry)
        return cleaned

    def _request_envelope(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
        permission: TokenPermission | None = None,
        operation: str | None = None,
        zone: str | None = None,
        account: str | None = None,
        manual_hint: str | None = None,
    ) -> dict[str, Any]:
        display_path = _display_path(path, params)
        try:
            response = self._client.request(method, self._url(path), params=params, json=json_body)
        except httpx.HTTPError as exc:
            detail = redact(f"{type(exc).__name__}: {exc}", self._token)
            raise CloudflareAPIError(
                summary=f"Network error while calling Cloudflare API: {method} {display_path} ({detail}).",
                method=method,
                path=display_path,
                kind="network",
                errors=[{"code": None, "message": "Could not reach api.cloudflare.com."}],
                zone=zone,
                account=account,
            ) from None

        payload: Any = None
        try:
            payload = response.json()
        except ValueError:
            payload = None

        errors: list[dict[str, Any]] = []
        messages: list[dict[str, Any]] = []
        if isinstance(payload, dict):
            if isinstance(payload.get("errors"), list):
                errors = [item for item in payload["errors"] if isinstance(item, dict)]
            if isinstance(payload.get("messages"), list):
                messages = [item for item in payload["messages"] if isinstance(item, dict)]

        success = isinstance(payload, dict) and payload.get("success") is True
        if response.status_code < 400 and success:
            return payload

        status = response.status_code
        codes: set[int] = set()
        for item in errors:
            try:
                codes.add(int(item.get("code")))
            except (TypeError, ValueError):
                continue
        auth_code = bool(codes & AUTH_ERROR_CODES)

        if status == 403:
            kind = "permission"
        elif status == 401 or (auth_code and status < 500):
            kind = "auth"
        elif status >= 500:
            kind = "server"
        elif status >= 400:
            kind = "validation"
        else:
            kind = "api"

        if not errors:
            if payload is None or not isinstance(payload, dict):
                snippet = _snippet(redact(response.text, self._token))
                text = f"Non-JSON response (HTTP {status})" + (f": {snippet}" if snippet else "")
                if not snippet and response.status_code < 400:
                    text = "Cloudflare returned success=false without error details."
                errors = [{"code": None, "message": text}]
            else:
                errors = [{"code": None, "message": "Cloudflare returned success=false without error details."}]
        errors = self._sanitize_items(errors)
        messages = self._sanitize_items(messages)

        op_suffix = f" while trying to {operation}" if operation else ""
        if kind == "permission":
            summary = (
                f"Cloudflare API denied {method} {display_path} (HTTP {status}){op_suffix} — "
                "the API token is missing a required permission or resource scope."
            )
        elif kind == "auth":
            summary = (
                f"Cloudflare API authentication failed for {method} {display_path} "
                f"(HTTP {status}){op_suffix}."
            )
        elif kind == "server":
            summary = (
                f"Cloudflare API server error for {method} {display_path} (HTTP {status}){op_suffix}. "
                "This is temporary on Cloudflare's side; wait a moment and re-run."
            )
        elif status == 429:
            summary = (
                f"Cloudflare API rate limit hit for {method} {display_path} (HTTP 429){op_suffix}. "
                "Wait a minute and re-run."
            )
        else:
            summary = (
                f"Cloudflare API rejected {method} {display_path} (HTTP {status}){op_suffix}: "
                "request/schema error."
            )

        raise CloudflareAPIError(
            summary=summary,
            method=method,
            path=display_path,
            status_code=status,
            errors=errors,
            messages=messages,
            permission=permission,
            kind=kind,
            zone=zone,
            account=account,
            manual_hint=manual_hint,
        )

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
        **kwargs: Any,
    ) -> Any:
        """Perform a request and return ``result`` from the Cloudflare envelope."""

        envelope = self._request_envelope(method, path, params=params, json_body=json_body, **kwargs)
        return envelope.get("result")

    def list_all(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        per_page: int = 100,
        max_pages: int = 1000,
        **kwargs: Any,
    ) -> list[Any]:
        """GET every page of a page/per_page-paginated list endpoint."""

        items: list[Any] = []
        page = 1
        while True:
            query: dict[str, Any] = dict(params or {})
            query["page"] = page
            query["per_page"] = per_page
            envelope = self._request_envelope("GET", path, params=query, **kwargs)
            result = envelope.get("result")
            display_path = _display_path(path, query)
            if not isinstance(result, list):
                raise CloudflareAPIError(
                    summary=(
                        f"Unexpected Cloudflare API response for GET {display_path}: expected a list in 'result'."
                    ),
                    method="GET",
                    path=display_path,
                    kind="validation",
                    errors=[{"code": None, "message": f"'result' was {type(result).__name__}"}],
                    zone=kwargs.get("zone"),
                    account=kwargs.get("account"),
                )
            items.extend(result)
            info = envelope.get("result_info")
            total_pages: int | None = None
            if isinstance(info, dict) and info.get("total_pages") is not None:
                try:
                    total_pages = int(info["total_pages"])
                except (TypeError, ValueError):
                    total_pages = None
            if total_pages is not None:
                if page >= total_pages:
                    break
            elif len(result) < per_page:
                break
            if not result:
                break
            page += 1
            if page > max_pages:
                raise CloudflareAPIError(
                    summary=f"Pagination limit exceeded while listing GET {path}.",
                    method="GET",
                    path=display_path,
                    kind="validation",
                    zone=kwargs.get("zone"),
                    account=kwargs.get("account"),
                )
        return items


# ---------------------------------------------------------------------------
# Reporter
# ---------------------------------------------------------------------------


class Reporter:
    def __init__(self, out: TextIO | None = None, err: TextIO | None = None) -> None:
        self.out = out if out is not None else sys.stdout
        self.err = err if err is not None else sys.stderr

    def line(self, message: str = "") -> None:
        print(message, file=self.out)

    def step(self, index: int, total: int, title: str) -> None:
        print(f"\n[{index}/{total}] {title}", file=self.out)

    def ok(self, label: str, status: str, detail: str = "") -> None:
        suffix = f" — {detail}" if detail else ""
        print(f"  [ok] {label}: {status}{suffix}", file=self.out)

    def plan(self, message: str) -> None:
        print(f"  [plan] {message}", file=self.out)

    def notice(self, message: str) -> None:
        print(f"  [info] {message}", file=self.out)

    def warn(self, message: str) -> None:
        print(f"  [warn] {message}", file=self.err)

    def error(self, message: str) -> None:
        print(f"[error] {message}", file=self.err)

    def indent_block(self, text: str, indent: str = "      ") -> None:
        for line in text.splitlines():
            print(f"{indent}{line}", file=self.out)


# ---------------------------------------------------------------------------
# Payload builders and pure helpers
# ---------------------------------------------------------------------------


def desired_ingress(cfg: Config) -> list[dict[str, str]]:
    return [
        {"hostname": cfg.domain, "service": cfg.service_url},
        {"service": "http_status:404"},
    ]


def desired_ingress_payload(cfg: Config) -> dict[str, Any]:
    # Only ``config.ingress`` is part of the current PUT schema. ``warp-routing``
    # is deprecated/read-only in responses and is intentionally not sent.
    return {"config": {"ingress": desired_ingress(cfg)}}


def desired_policy_body(cfg: Config, *, include_empty_restrictions: bool = False) -> dict[str, Any]:
    body: dict[str, Any] = {
        "name": cfg.policy_name,
        "decision": "allow",
        "include": [{"email": {"email": cfg.allowed_email}}],
    }
    if include_empty_restrictions:
        body["exclude"] = []
        body["require"] = []
    return body


def desired_oauth_configuration(extra_allowed_uris: Sequence[str] = ()) -> dict[str, Any]:
    """Managed OAuth config that lets Gemini register itself via DCR.

    Cloudflare enables Dynamic Client Registration by default when Managed OAuth
    is enabled, but with no hosted redirect URIs allowed. Gemini registers all
    six Google redirect URIs at once and rejects partial registrations, so all
    six patterns must be present. Any additional redirect URIs already on the
    app are preserved so other MCP clients keep working.
    """
    allowed_uris = list(GEMINI_REDIRECT_URIS)
    for uri in extra_allowed_uris:
        if isinstance(uri, str) and uri and uri not in allowed_uris:
            allowed_uris.append(uri)
    return {
        "enabled": True,
        "dynamic_client_registration": {
            "enabled": True,
            "allow_any_on_localhost": True,
            "allow_any_on_loopback": True,
            "allowed_uris": allowed_uris,
        },
    }


def _existing_extra_allowed_uris(app: Mapping[str, Any] | None) -> list[str]:
    """Return non-Gemini redirect URIs already configured on an existing app."""
    if not isinstance(app, Mapping):
        return []
    oauth = app.get("oauth_configuration")
    if not isinstance(oauth, Mapping):
        return []
    dcr = oauth.get("dynamic_client_registration")
    if not isinstance(dcr, Mapping):
        return []
    raw_uris = dcr.get("allowed_uris")
    if not isinstance(raw_uris, list):
        return []
    extras: list[str] = []
    for uri in raw_uris:
        if isinstance(uri, str) and uri and uri not in GEMINI_REDIRECT_URIS and uri not in extras:
            extras.append(uri)
    return extras


def desired_app_body(
    cfg: Config, *, extra_allowed_uris: Sequence[str] = ()
) -> dict[str, Any]:
    # These fields are accepted by both POST and PUT; read-only response fields
    # (id, aud, created_at, updated_at, account_id, ...) are never sent.
    return {
        "name": cfg.app_name,
        "domain": cfg.domain,
        "type": APP_TYPE,
        "destinations": [{"type": "public", "uri": cfg.domain}],
        "session_duration": APP_SESSION_DURATION,
        "app_launcher_visible": False,
        "oauth_configuration": desired_oauth_configuration(extra_allowed_uris),
    }


def _non_empty_origin_request(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    for item in value.values():
        if item in (None, "", [], {}):
            continue
        return True
    return False


def _normalize_ingress_rule(rule: Any) -> dict[str, Any] | None:
    if not isinstance(rule, dict):
        return None
    return {
        "hostname": str(rule.get("hostname") or "").strip().lower().rstrip("."),
        "path": str(rule.get("path") or "").strip(),
        "service": str(rule.get("service") or "").strip(),
        "has_origin_request": _non_empty_origin_request(rule.get("originRequest")),
    }


def ingress_matches(existing: Any, desired: Sequence[Mapping[str, Any]]) -> bool:
    if not isinstance(existing, list) or len(existing) != len(desired):
        return False
    existing_norm = [_normalize_ingress_rule(rule) for rule in existing]
    desired_norm = [_normalize_ingress_rule(rule) for rule in desired]
    if any(rule is None for rule in existing_norm):
        return False
    assert all(rule is not None for rule in existing_norm)
    assert all(rule is not None for rule in desired_norm)
    for current, wanted in zip(existing_norm, desired_norm):
        assert current is not None and wanted is not None
        if current["hostname"] != wanted["hostname"]:
            return False
        if current["path"] != wanted["path"]:
            return False
        if current["service"] != wanted["service"]:
            return False
        if current["has_origin_request"]:
            return False
    return True


def describe_ingress_rules(ingress: Any) -> str:
    if not isinstance(ingress, list) or not ingress:
        return "(none)"
    parts: list[str] = []
    for rule in ingress:
        if not isinstance(rule, dict):
            continue
        hostname = str(rule.get("hostname") or "*")
        service = str(rule.get("service") or "?")
        parts.append(f"{hostname} -> {service}")
    return ", ".join(parts) if parts else "(none)"


def normalize_dns_name(name: Any) -> str:
    return str(name or "").strip().lower().rstrip(".")


def normalize_dns_content(content: Any) -> str:
    return str(content or "").strip().lower().rstrip(".")


def find_dns_conflicts(records: Sequence[Mapping[str, Any]], domain: str) -> list[Mapping[str, Any]]:
    conflicts: list[Mapping[str, Any]] = []
    for record in records:
        if normalize_dns_name(record.get("name")) != domain:
            continue
        if str(record.get("type") or "").upper() != "CNAME":
            conflicts.append(record)
    return conflicts


def format_dns_conflicts(
    conflicts: Sequence[Mapping[str, Any]], *, domain: str, root_zone: str
) -> str:
    lines = [
        f"DNS conflict at {domain}: found non-CNAME record(s) that cannot coexist with the required CNAME.",
    ]
    for record in conflicts:
        content = str(record.get("content") or "")
        if len(content) > 80:
            content = content[:79] + "…"
        proxied = record.get("proxied")
        proxied_text = "yes" if proxied is True else ("no" if proxied is False else "n/a")
        lines.append(
            f"  - {str(record.get('type') or '?'):<5} {record.get('name')} → {content} "
            f"(id: {record.get('id', '?')}, proxied: {proxied_text})"
        )
    lines.extend(
        [
            "This script never deletes or rewrites non-CNAME DNS records automatically, so it stopped before making changes.",
            f"To fix: open the Cloudflare dashboard → {root_zone} → DNS → Records, delete or rename the record(s) "
            f"listed above (save their values first if you still need them), then re-run this script.",
        ]
    )
    return "\n".join(lines)


def policy_include_emails(policy: Mapping[str, Any]) -> set[str]:
    emails: set[str] = set()
    include = policy.get("include")
    if not isinstance(include, list):
        return emails
    for rule in include:
        if not isinstance(rule, dict):
            continue
        email_obj = rule.get("email")
        if isinstance(email_obj, dict) and isinstance(email_obj.get("email"), str):
            emails.add(email_obj["email"].strip().lower())
    return emails


def _is_email_include_rule(rule: Any, email_lower: str) -> bool:
    if not isinstance(rule, dict) or set(rule.keys()) != {"email"}:
        return False
    email_obj = rule.get("email")
    if not isinstance(email_obj, dict) or set(email_obj.keys()) != {"email"}:
        return False
    value = email_obj.get("email")
    return isinstance(value, str) and value.strip().lower() == email_lower


def _policy_has_details(policy: Mapping[str, Any]) -> bool:
    return "decision" in policy and isinstance(policy.get("include"), list)


def policy_matches_email_allow(policy: Mapping[str, Any], email: str) -> bool:
    """True if the policy is an allow policy with an include-email rule for ``email``."""

    if not _policy_has_details(policy):
        return False
    if str(policy.get("decision") or "").lower() != "allow":
        return False
    email_lower = email.strip().lower()
    include = policy.get("include") or []
    return any(_is_email_include_rule(rule, email_lower) for rule in include)


def policy_is_exact_email_allow(policy: Mapping[str, Any], email: str) -> bool:
    """True if the policy allows exactly ``email`` via one include-email rule."""

    if not _policy_has_details(policy):
        return False
    if str(policy.get("decision") or "").lower() != "allow":
        return False
    email_lower = email.strip().lower()
    include = policy.get("include")
    if not isinstance(include, list) or len(include) != 1:
        return False
    if not _is_email_include_rule(include[0], email_lower):
        return False
    for key in ("exclude", "require"):
        value = policy.get(key)
        if value:
            return False
    return True


def policy_is_broad_allow(policy: Mapping[str, Any]) -> bool:
    if str(policy.get("decision") or "").lower() != "allow":
        return False
    include = policy.get("include")
    if not isinstance(include, list):
        return False
    return any(isinstance(rule, dict) and "everyone" in rule for rule in include)


def describe_policy(policy: Mapping[str, Any]) -> str:
    name = policy.get("name") or "<unnamed>"
    pid = policy.get("id") or "?"
    decision = policy.get("decision") or "?"
    return f'"{name}" ({decision}, id {pid})'


def normalize_app_domain(value: Any) -> str:
    return str(value or "").strip().lower().rstrip("/")


def app_matches_domain(app: Mapping[str, Any], domain: str) -> bool:
    if normalize_app_domain(app.get("domain")) == domain:
        return True
    destinations = app.get("destinations")
    if isinstance(destinations, list):
        for destination in destinations:
            if isinstance(destination, dict) and normalize_app_domain(destination.get("uri")) == domain:
                return True
    return False


def find_access_app(
    apps: Sequence[Mapping[str, Any]], domain: str
) -> tuple[Mapping[str, Any] | None, list[Mapping[str, Any]]]:
    """Find the Access app protecting ``domain``; returns (chosen, other_matches)."""

    exact = [
        app
        for app in apps
        if isinstance(app, dict) and normalize_app_domain(app.get("domain")) == domain
    ]
    destination_only = [
        app
        for app in apps
        if isinstance(app, dict) and app not in exact and app_matches_domain(app, domain)
    ]
    candidates = exact + destination_only
    if not candidates:
        return None, []
    return candidates[0], candidates[1:]


def _resolve_attached_policies(
    app: Mapping[str, Any] | None, reusable_by_id: Mapping[str, Mapping[str, Any]]
) -> list[dict[str, Any]]:
    if not app:
        return []
    resolved: list[dict[str, Any]] = []
    seen: set[str] = set()
    raw_policies = app.get("policies")
    if not isinstance(raw_policies, list):
        return []
    for raw in raw_policies:
        if isinstance(raw, str):
            pid = raw
            data: dict[str, Any] = {}
        elif isinstance(raw, dict):
            raw_id = raw.get("id")
            if not isinstance(raw_id, str) or not raw_id:
                continue
            pid = raw_id
            data = dict(raw)
        else:
            continue
        if pid in seen:
            continue
        seen.add(pid)
        merged: dict[str, Any] = dict(reusable_by_id.get(pid, {}))
        for key, value in data.items():
            if value is not None:
                merged[key] = value
        merged["id"] = pid
        resolved.append(merged)
    return resolved


def _policy_rank(policy: Mapping[str, Any], cfg: Config, reusable_ids: set[str]) -> tuple[int, ...]:
    exact = policy_is_exact_email_allow(policy, cfg.allowed_email)
    canonical = policy.get("name") == cfg.policy_name
    reusable = policy.get("id") in reusable_ids
    precedence = policy.get("precedence")
    precedence_key = precedence if isinstance(precedence, int) else 10**6
    return (
        int(canonical and exact),
        int(reusable and exact),
        int(exact),
        int(canonical),
        int(reusable),
        -precedence_key,
    )


def _precedence_sort_key(policy: Mapping[str, Any]) -> tuple[int, str]:
    precedence = policy.get("precedence")
    return (
        precedence if isinstance(precedence, int) else 10**6,
        str(policy.get("id") or ""),
    )


def _policy_ref_for_put(
    policy: Mapping[str, Any], precedence: int, reusable_ids: set[str]
) -> dict[str, Any]:
    """Serialize an attached policy for an app POST/PUT.

    Reusable policies are referenced by id link (``{"id", "precedence"}``).
    Legacy app-scoped policies (not in the reusable list) are sent back as
    inline objects with their writable fields so an app update preserves them.
    """

    pid = str(policy.get("id") or "")
    if pid in reusable_ids or not _policy_has_details(policy):
        return {"id": pid, "precedence": precedence}
    body: dict[str, Any] = {
        "id": pid,
        "precedence": precedence,
        "name": policy.get("name") or f"Policy {pid}",
        "decision": policy.get("decision"),
        "include": policy.get("include") if isinstance(policy.get("include"), list) else [],
        "exclude": policy.get("exclude") if isinstance(policy.get("exclude"), list) else [],
        "require": policy.get("require") if isinstance(policy.get("require"), list) else [],
    }
    for key in LEGACY_POLICY_WRITABLE_FIELDS:
        value = policy.get(key)
        if value is not None:
            body[key] = value
    return body


def app_mismatches(app: Mapping[str, Any], cfg: Config) -> list[str]:
    mismatches: list[str] = []
    if app.get("name") != cfg.app_name:
        mismatches.append("name")
    if normalize_app_domain(app.get("domain")) != cfg.domain:
        mismatches.append("domain")
    if app.get("type") != APP_TYPE:
        mismatches.append("type")

    normalized_destinations: list[dict[str, Any]] = []
    destinations = app.get("destinations")
    if isinstance(destinations, list):
        for destination in destinations:
            if not isinstance(destination, dict):
                normalized_destinations.append({"type": None, "uri": None})
                continue
            entry: dict[str, Any] = {
                "type": destination.get("type"),
                "uri": normalize_app_domain(destination.get("uri")),
            }
            if destination.get("overrides"):
                entry["overrides"] = destination.get("overrides")
            normalized_destinations.append(entry)
    desired_destinations = [{"type": "public", "uri": cfg.domain}]
    if normalized_destinations != desired_destinations:
        mismatches.append("destinations")

    if app.get("session_duration") != APP_SESSION_DURATION:
        mismatches.append("session_duration")
    if app.get("app_launcher_visible") is not False:
        mismatches.append("app_launcher_visible")
    oauth = app.get("oauth_configuration")
    if not (isinstance(oauth, dict) and oauth.get("enabled") is True):
        mismatches.append("oauth_configuration.enabled")
    else:
        dcr = oauth.get("dynamic_client_registration")
        if not (isinstance(dcr, dict) and dcr.get("enabled") is True):
            mismatches.append("oauth_configuration.dynamic_client_registration.enabled")
        else:
            if dcr.get("allow_any_on_localhost") is not True:
                mismatches.append("oauth_configuration.dynamic_client_registration.allow_any_on_localhost")
            if dcr.get("allow_any_on_loopback") is not True:
                mismatches.append("oauth_configuration.dynamic_client_registration.allow_any_on_loopback")
            existing_uris = dcr.get("allowed_uris")
            if not isinstance(existing_uris, list) or any(
                required not in existing_uris for required in GEMINI_REDIRECT_URIS
            ):
                mismatches.append(
                    "oauth_configuration.dynamic_client_registration.allowed_uris (Gemini redirect URIs)"
                )
    return mismatches


def _extract_aud(app: Any) -> str | None:
    if not isinstance(app, dict):
        return None
    aud = app.get("aud")
    if isinstance(aud, str) and aud.strip():
        return aud.strip()
    return None


def format_json(payload: Any) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Wrangler tunnel helpers
# ---------------------------------------------------------------------------


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


CommandRunner = Callable[[Sequence[str], Mapping[str, str], Path], CommandResult]
WhichFunc = Callable[[str], str | None]


def wrangler_list_command() -> list[str]:
    # Current Wrangler `tunnel list` accepts no flags (no --json), so we parse
    # its table output and also accept JSON-ish output defensively.
    return ["npx", "--yes", "wrangler", "tunnel", "list"]


def wrangler_create_command(name: str) -> list[str]:
    return ["npx", "--yes", "wrangler", "tunnel", "create", name]


def default_command_runner(cmd: Sequence[str], env: Mapping[str, str], cwd: Path) -> CommandResult:
    try:
        proc = subprocess.run(
            list(cmd),
            env=dict(env),
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
        )
    except FileNotFoundError as exc:
        raise SetupError(
            f"Command not found: {cmd[0]!r}. Install Node.js (which provides npx) and re-run."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise SetupError(
            f"Command timed out after 600s: {' '.join(cmd)}. Check your network connection to npm "
            "and Cloudflare, then re-run."
        ) from exc
    return CommandResult(proc.returncode, proc.stdout or "", proc.stderr or "")


def output_lists_tunnel(output: str, name: str) -> bool:
    """Return True if Wrangler tunnel list output contains the exact tunnel name."""

    if not output:
        return False
    cleaned = ANSI_ESCAPE_RE.sub("", output)

    # JSON-ish output (e.g. future `--json` flag or test doubles).
    name_json = json.dumps(name)
    if re.search(r'"name"\s*:\s*' + re.escape(name_json), cleaned):
        return True
    stripped = cleaned.strip()
    if stripped.startswith(("[", "{")):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
        entries: list[Any] = []
        if isinstance(parsed, list):
            entries = parsed
        elif isinstance(parsed, dict):
            for key in ("tunnels", "result", "items"):
                if isinstance(parsed.get(key), list):
                    entries = parsed[key]
                    break
        for entry in entries:
            if isinstance(entry, dict) and entry.get("name") == name:
                return True

    # Default Wrangler table:
    #   ID                                   Name       Status    Created
    #   f70ff985-a4ef-4643-bbbc-4a0ed4fc8415 my-app     healthy   2026-01-15T10:30:00Z
    for raw_line in cleaned.splitlines():
        line = raw_line.strip().strip("│|").strip()
        if not line:
            continue
        tokens = line.split()
        if not tokens:
            continue
        lowered = [token.lower() for token in tokens[:2]]
        if lowered[0] == "id" and len(lowered) > 1 and lowered[1] == "name":
            continue
        for index, token in enumerate(tokens[:-1]):
            if UUID_TOKEN_RE.fullmatch(token) and tokens[index + 1] == name:
                return True
    return False


# ---------------------------------------------------------------------------
# Step: zone + account discovery
# ---------------------------------------------------------------------------


@dataclass
class ZoneInfo:
    zone_id: str
    zone_name: str
    account_id: str
    account_name: str | None = None
    used_overrides: bool = False


def discover_zone_and_account(
    client: CloudflareClient, cfg: Config, console: Reporter
) -> ZoneInfo:
    zone_id = cfg.zone_id_override
    account_id = cfg.account_id_override
    account_name: str | None = None

    if zone_id and account_id:
        console.ok(
            "Zone / account",
            "unchanged",
            f"using CLOUDFLARE_ZONE_ID={zone_id} and CLOUDFLARE_ACCOUNT_ID={account_id}",
        )
        return ZoneInfo(
            zone_id=zone_id,
            zone_name=cfg.root_zone,
            account_id=account_id,
            account_name=None,
            used_overrides=True,
        )

    zones = client.list_all(
        "/zones",
        params={"name": cfg.root_zone},
        per_page=50,
        permission=PERM_ZONE_READ,
        operation="discover the zone",
        zone=cfg.root_zone,
    )
    matches = [
        zone
        for zone in zones
        if isinstance(zone, dict) and normalize_dns_name(zone.get("name")) == cfg.root_zone
    ]
    if not matches:
        names = ", ".join(str(z.get("name")) for z in zones[:5] if isinstance(z, dict)) or "(none)"
        raise SetupError(
            f"Zone {cfg.root_zone!r} was not found for this Cloudflare API token (zones returned: {names}).\n"
            f"Check ROOT_ZONE in {cfg.env_file} and make sure the token's Zone Resources include {cfg.root_zone}."
        )
    active = [zone for zone in matches if str(zone.get("status") or "").lower() == "active"]
    zone = active[0] if active else matches[0]
    discovered_zone_id = zone.get("id")
    if not isinstance(discovered_zone_id, str) or not discovered_zone_id:
        raise SetupError(f"Cloudflare returned zone {cfg.root_zone!r} without an id.")
    zone_id = zone_id or discovered_zone_id
    account = zone.get("account") if isinstance(zone.get("account"), dict) else {}
    discovered_account_id = account.get("id") if isinstance(account.get("id"), str) else None
    account_id = account_id or discovered_account_id
    if not account_id:
        raise SetupError(
            f"Could not determine the Cloudflare account id for zone {cfg.root_zone!r}. "
            "Set CLOUDFLARE_ACCOUNT_ID in your environment or .env and re-run."
        )
    account_name = account.get("name") if isinstance(account.get("name"), str) else None
    account_display = f"{account_name} ({account_id})" if account_name else account_id
    console.ok("Zone / account", "unchanged", f"{cfg.root_zone} ({zone_id}) · account {account_display}")
    return ZoneInfo(
        zone_id=zone_id,
        zone_name=cfg.root_zone,
        account_id=account_id,
        account_name=account_name,
    )


# ---------------------------------------------------------------------------
# Step: team domain discovery
# ---------------------------------------------------------------------------


def resolve_team_domain(
    client: CloudflareClient,
    cfg: Config,
    zone: ZoneInfo | None,
    console: Reporter,
    *,
    dry_run: bool,
) -> tuple[str, bool]:
    """Return ``(team_domain, discovered_from_api)``."""

    if cfg.team_domain:
        console.ok("Team domain", "unchanged", cfg.team_domain)
        return cfg.team_domain, False

    assert zone is not None
    account = _account_label(zone)
    organization = client.request(
        "GET",
        f"/accounts/{zone.account_id}/access/organizations",
        permission=PERM_ACCESS_ORGS_READ,
        operation="discover the Zero Trust team domain",
        zone=cfg.root_zone,
        account=account,
        manual_hint=TEAM_DOMAIN_MANUAL_HINT,
    )
    auth_domain = organization.get("auth_domain") if isinstance(organization, dict) else None
    if not isinstance(auth_domain, str) or not auth_domain.strip():
        raise SetupError(
            "Cloudflare returned the Zero Trust organization without an auth_domain (team domain).\n"
            + TEAM_DOMAIN_MANUAL_HINT
        )
    if is_placeholder_team_domain(auth_domain):
        raise SetupError(
            f"Cloudflare returned an unusable auth_domain ({auth_domain!r}).\n" + TEAM_DOMAIN_MANUAL_HINT
        )
    try:
        team_domain = normalize_team_domain(auth_domain)
    except ConfigError as exc:
        raise SetupError(f"Cloudflare returned an invalid auth_domain ({auth_domain!r}): {exc}") from None
    if dry_run:
        console.plan(
            f"Team domain: {team_domain} (discovered) — would write CF_TEAM_DOMAIN to {cfg.env_file.name}"
        )
    else:
        console.ok(
            "Team domain",
            "updated",
            f"{team_domain} (discovered) — will write CF_TEAM_DOMAIN to {cfg.env_file.name}",
        )
    return team_domain, True


# ---------------------------------------------------------------------------
# Step: DNS read + conflict pre-flight
# ---------------------------------------------------------------------------


def list_dns_records(
    client: CloudflareClient, zone: ZoneInfo, domain: str, cfg: Config
) -> list[dict[str, Any]]:
    records = client.list_all(
        f"/zones/{zone.zone_id}/dns_records",
        params={"name": domain},
        per_page=100,
        permission=PERM_DNS_EDIT,
        operation="list DNS records",
        zone=cfg.root_zone,
        account=_account_label(zone),
    )
    return [
        record
        for record in records
        if isinstance(record, dict) and normalize_dns_name(record.get("name")) == domain
    ]


def preflight_dns(
    client: CloudflareClient,
    cfg: Config,
    zone: ZoneInfo,
    console: Reporter,
) -> list[dict[str, Any]]:
    records = list_dns_records(client, zone, cfg.domain, cfg)
    conflicts = find_dns_conflicts(records, cfg.domain)
    if conflicts:
        raise DNSConflictError(format_dns_conflicts(conflicts, domain=cfg.domain, root_zone=cfg.root_zone))
    cnames = [r for r in records if str(r.get("type") or "").upper() == "CNAME"]
    if not records:
        console.ok("DNS preflight", "unchanged", f"no existing record at {cfg.domain}")
    elif not cnames:
        console.ok("DNS preflight", "unchanged", f"no conflicting records at {cfg.domain}")
    else:
        first = cnames[0]
        console.ok(
            "DNS preflight",
            "unchanged",
            f"found CNAME {cfg.domain} → {first.get('content')} (proxied={first.get('proxied')})",
        )
        if len(cnames) > 1:
            console.warn(
                f"Multiple CNAME records exist at {cfg.domain} ({len(cnames)}); "
                "the script will reconcile the one pointing at the tunnel target (or the first) and leave the rest untouched."
            )
    return records


def reconcile_dns_record(
    client: CloudflareClient,
    cfg: Config,
    zone: ZoneInfo,
    tunnel_id: str | None,
    records: Sequence[Mapping[str, Any]],
    console: Reporter,
    *,
    dry_run: bool,
) -> str:
    conflicts = find_dns_conflicts(records, cfg.domain)
    if conflicts:
        raise DNSConflictError(format_dns_conflicts(conflicts, domain=cfg.domain, root_zone=cfg.root_zone))

    target = f"{tunnel_id}.cfargotunnel.com" if tunnel_id else "<tunnel_id>.cfargotunnel.com"
    target_norm = target.lower()
    cnames = [
        record
        for record in records
        if normalize_dns_name(record.get("name")) == cfg.domain
        and str(record.get("type") or "").upper() == "CNAME"
    ]
    existing: Mapping[str, Any] | None = None
    if cnames:
        matching = [r for r in cnames if normalize_dns_content(r.get("content")) == target_norm]
        existing = matching[0] if matching else cnames[0]
        if len(cnames) > 1:
            extra_ids = ", ".join(str(r.get("id")) for r in cnames if r is not existing)
            console.warn(
                f"Multiple CNAME records found at {cfg.domain}; reconciling {existing.get('id')} and "
                f"leaving these untouched: {extra_ids}. Remove stale duplicates manually if needed."
            )

    payload = {
        "type": "CNAME",
        "name": cfg.domain,
        "content": target,
        "ttl": 1,
        "proxied": True,
    }
    account = _account_label(zone)

    if existing is None:
        path = f"/zones/{zone.zone_id}/dns_records"
        if dry_run:
            console.plan(f"DNS record: would create CNAME {cfg.domain} → {target} (proxied, TTL auto)")
            console.plan(f"POST {path}")
            console.indent_block(format_json(payload))
            return "planned-create"
        client.request(
            "POST",
            path,
            json_body=payload,
            permission=PERM_DNS_EDIT,
            operation="create the DNS CNAME record",
            zone=cfg.root_zone,
            account=account,
        )
        console.ok("DNS record", "created", f"CNAME {cfg.domain} → {target} (proxied, TTL auto)")
        return "created"

    record_id = str(existing.get("id") or "")
    old_content = existing.get("content")
    old_proxied = existing.get("proxied")
    same = (
        tunnel_id is not None
        and normalize_dns_content(old_content) == target_norm
        and old_proxied is True
    )
    if same:
        console.ok("DNS record", "unchanged", f"CNAME {cfg.domain} → {target} (proxied, TTL auto)")
        return "unchanged"

    path = f"/zones/{zone.zone_id}/dns_records/{record_id}"
    summary = (
        f"CNAME {cfg.domain}: {old_content} (proxied={old_proxied}) → {target} (proxied=True, TTL auto)"
    )
    if dry_run:
        console.plan(f"DNS record: would update {summary}")
        console.plan(f"PUT {path}")
        console.indent_block(format_json(payload))
        return "planned-update"
    client.request(
        "PUT",
        path,
        json_body=payload,
        permission=PERM_DNS_EDIT,
        operation="update the DNS CNAME record",
        zone=cfg.root_zone,
        account=account,
    )
    console.ok("DNS record", "updated", summary)
    return "updated"


# ---------------------------------------------------------------------------
# Step: tunnel via Wrangler + API lookup
# ---------------------------------------------------------------------------


def _wrangler_failure(step: str, cmd: Sequence[str], result: CommandResult, token: str) -> SetupError:
    output = "\n".join(part for part in (result.stdout.strip(), result.stderr.strip()) if part)
    output = redact(output, token)
    if len(output) > 2000:
        output = output[-2000:]
    lines = [
        f"Wrangler failed while trying to {step}: `{' '.join(cmd)}` exited with code {result.returncode}."
    ]
    if re.search(
        r"not logged in|not authenticated|wrangler login|login required|authentication error|"
        r"unauthorized|code.{0,3}10000|invalid api token|oauth|permission|403",
        output,
        re.I,
    ):
        lines.extend(["", WRANGLER_AUTH_HINT])
    if output:
        lines.extend(["", "Wrangler output (redacted):", output])
    lines.extend(
        [
            "",
            "Troubleshooting:",
            "  - Make sure Node.js/npx is installed and npm can download Wrangler",
            "    (`npx --yes wrangler --version`).",
            "  - Make sure the API token has Account -> Cloudflare Tunnel -> Edit and that it is scoped",
            "    to the account that owns your zone.",
            "  - Or create the tunnel once (dashboard: Networking -> Tunnels -> Create a tunnel, or",
            f"    `npx --yes wrangler tunnel create {step_name_placeholder(cmd)}`), then re-run with --skip-tunnel-create.",
        ]
    )
    return SetupError("\n".join(lines))


def step_name_placeholder(cmd: Sequence[str]) -> str:
    return cmd[-1] if cmd and cmd[-2:-1] == ["create"] else "<TUNNEL_NAME>"


def find_tunnel_by_name(
    client: CloudflareClient, zone: ZoneInfo, cfg: Config
) -> dict[str, Any] | None:
    tunnels = client.list_all(
        f"/accounts/{zone.account_id}/cfd_tunnel",
        params={"name": cfg.tunnel_name, "is_deleted": "false"},
        per_page=100,
        permission=PERM_TUNNEL_EDIT,
        operation="look up the Cloudflare Tunnel",
        zone=cfg.root_zone,
        account=_account_label(zone),
    )
    matches = [
        tunnel
        for tunnel in tunnels
        if isinstance(tunnel, dict)
        and tunnel.get("name") == cfg.tunnel_name
        and not tunnel.get("deleted_at")
        and tunnel.get("deleted") is not True
    ]
    if not matches:
        return None
    if len(matches) > 1:
        remote = [t for t in matches if t.get("config_src") != "local"]
        return (remote or matches)[0]
    return matches[0]


def _wrangler_env(cfg: Config, account_id: str) -> dict[str, str]:
    env = dict(os.environ)
    env["CLOUDFLARE_API_TOKEN"] = cfg.api_token
    env["CLOUDFLARE_ACCOUNT_ID"] = account_id
    env["WRANGLER_SEND_METRICS"] = "false"
    env["NO_COLOR"] = "1"
    env["FORCE_COLOR"] = "0"
    return env


def ensure_tunnel(
    client: CloudflareClient,
    cfg: Config,
    zone: ZoneInfo,
    console: Reporter,
    *,
    dry_run: bool,
    skip_tunnel_create: bool,
    runner: CommandRunner,
    which: WhichFunc,
) -> str | None:
    """Ensure the tunnel exists and return its id (None only when dry-run and absent)."""

    account = _account_label(zone)

    if dry_run:
        tunnel = find_tunnel_by_name(client, zone, cfg)
        if skip_tunnel_create:
            console.plan("--skip-tunnel-create: would skip Wrangler and look up the tunnel via the API")
        else:
            console.plan(f"would run: {' '.join(wrangler_list_command())}")
            if tunnel is None:
                console.plan(
                    f"if not listed, would run: {' '.join(wrangler_create_command(cfg.tunnel_name))}"
                )
            else:
                console.plan(
                    f"tunnel {cfg.tunnel_name!r} already exists per API → `tunnel create` would be skipped"
                )
            if which("npx") is None:
                console.warn(
                    "npx was not found on PATH; a real run without --skip-tunnel-create would stop with "
                    "install instructions."
                )
        if tunnel is None:
            console.plan(
                f"tunnel {cfg.tunnel_name!r} not found in account yet; ingress/DNS below use <tunnel_id> placeholders"
            )
            return None
        tunnel_id = tunnel.get("id")
        if not isinstance(tunnel_id, str) or not tunnel_id:
            raise SetupError(f"Cloudflare returned tunnel {cfg.tunnel_name!r} without an id.")
        if tunnel.get("config_src") == "local":
            console.warn(
                f"tunnel {cfg.tunnel_name!r} is locally managed (config_src=local); remote ingress cannot be configured."
            )
        console.ok("Tunnel", "unchanged", f"{cfg.tunnel_name} ({tunnel_id})")
        return tunnel_id

    # Production run: Wrangler first (idempotent list -> create only when absent).
    if not skip_tunnel_create:
        if which("npx") is None:
            raise SetupError(
                "`npx` was not found on PATH, so Wrangler cannot create or list the Cloudflare Tunnel.\n"
                "Install Node.js 20+ (which provides npx), for example:\n"
                "  brew install node            # macOS\n"
                "  sudo apt install nodejs npm  # Debian/Ubuntu\n"
                "Then re-run this script. Notes:\n"
                "  - Wrangler tunnel commands need API token auth, not `wrangler login`: create a token with\n"
                "    Account → Cloudflare Tunnel → Edit. This script passes CLOUDFLARE_API_TOKEN and\n"
                "    CLOUDFLARE_ACCOUNT_ID to `npx --yes wrangler` automatically.\n"
                f"  - If you already created the tunnel '{cfg.tunnel_name}' (dashboard: Networking → Tunnels, or\n"
                "    Wrangler), you can skip Node.js entirely and re-run with --skip-tunnel-create."
            )
        env = _wrangler_env(cfg, zone.account_id)
        list_cmd = wrangler_list_command()
        list_result = runner(list_cmd, env, PROJECT_ROOT)
        if list_result.returncode != 0:
            raise _wrangler_failure("list Cloudflare Tunnels", list_cmd, list_result, cfg.api_token)
        combined_list = redact(f"{list_result.stdout}\n{list_result.stderr}", cfg.api_token)
        if output_lists_tunnel(combined_list, cfg.tunnel_name):
            console.ok("Tunnel (Wrangler)", "unchanged", f"tunnel {cfg.tunnel_name!r} already exists")
        else:
            create_cmd = wrangler_create_command(cfg.tunnel_name)
            console.notice(f"Tunnel {cfg.tunnel_name!r} not listed; creating it with Wrangler...")
            create_result = runner(create_cmd, env, PROJECT_ROOT)
            if create_result.returncode != 0:
                raise _wrangler_failure(
                    f"create Cloudflare Tunnel {cfg.tunnel_name!r}", create_cmd, create_result, cfg.api_token
                )
            console.ok("Tunnel (Wrangler)", "created", f"tunnel {cfg.tunnel_name!r}")
    else:
        console.ok(
            "Tunnel (Wrangler)",
            "unchanged",
            "--skip-tunnel-create given; skipping `wrangler tunnel list/create`",
        )

    tunnel = find_tunnel_by_name(client, zone, cfg)
    if tunnel is None:
        if skip_tunnel_create:
            raise SetupError(
                f"Tunnel {cfg.tunnel_name!r} was not found in Cloudflare account {account} and "
                "--skip-tunnel-create prevented creating it.\n"
                "Create it once, then re-run:\n"
                f"  npx --yes wrangler tunnel create {cfg.tunnel_name}\n"
                "or in the dashboard: Networking → Tunnels → Create a tunnel (remotely managed), "
                "or drop --skip-tunnel-create and let this script create it via Wrangler."
            )
        raise SetupError(
            f"Wrangler finished, but tunnel {cfg.tunnel_name!r} was not found via "
            f"GET /accounts/{zone.account_id}/cfd_tunnel?name={cfg.tunnel_name}&is_deleted=false "
            f"in account {account}.\n"
            "Possible causes:\n"
            "  - The tunnel belongs to a different Cloudflare account than the one that owns "
            f"{cfg.root_zone}; set CLOUDFLARE_ACCOUNT_ID if needed.\n"
            "  - Cloudflare API listing is lagging a few seconds; re-run this script.\n"
            "  - The tunnel was deleted right after creation; check `npx --yes wrangler tunnel list`."
        )
    if tunnel.get("config_src") == "local":
        raise SetupError(
            f"Tunnel {cfg.tunnel_name!r} ({tunnel.get('id')}) is locally managed (config_src=local); "
            "this script configures remote ingress and needs a remotely-managed tunnel.\n"
            "Create a remotely-managed tunnel with `npx --yes wrangler tunnel create <name>` or in the "
            "dashboard (Networking → Tunnels → Create a tunnel), or delete/recreate the local tunnel."
        )
    tunnel_id = tunnel.get("id")
    if not isinstance(tunnel_id, str) or not tunnel_id:
        raise SetupError(f"Cloudflare returned tunnel {cfg.tunnel_name!r} without an id.")
    console.ok("Tunnel", "unchanged", f"{cfg.tunnel_name} ({tunnel_id})")
    return tunnel_id


# ---------------------------------------------------------------------------
# Step: tunnel ingress configuration
# ---------------------------------------------------------------------------


def reconcile_tunnel_config(
    client: CloudflareClient,
    cfg: Config,
    zone: ZoneInfo,
    tunnel_id: str | None,
    console: Reporter,
    *,
    dry_run: bool,
) -> str:
    desired = desired_ingress(cfg)
    payload = desired_ingress_payload(cfg)
    account = _account_label(zone)

    if tunnel_id is None:
        # Only reachable in dry-run when the tunnel does not exist yet.
        console.plan(
            f"Tunnel ingress: would create/update {cfg.domain} → {cfg.service_url} (PUT replaces all ingress rules)"
        )
        console.plan("PUT /accounts/<account_id>/cfd_tunnel/<tunnel_id>/configurations")
        console.indent_block(format_json(payload))
        return "planned-create"

    path = f"/accounts/{zone.account_id}/cfd_tunnel/{tunnel_id}/configurations"
    try:
        result = client.request(
            "GET",
            path,
            permission=PERM_TUNNEL_EDIT,
            operation="read the tunnel ingress configuration",
            zone=cfg.root_zone,
            account=account,
        )
    except CloudflareAPIError as exc:
        if exc.status_code == 404:
            result = None
        else:
            raise

    existing_config = result.get("config") if isinstance(result, dict) else None
    existing_ingress = existing_config.get("ingress") if isinstance(existing_config, dict) else None
    if ingress_matches(existing_ingress, desired):
        console.ok(
            "Tunnel ingress",
            "unchanged",
            f"{cfg.domain} → {cfg.service_url}, catch-all http_status:404",
        )
        return "unchanged"

    status = "created" if not existing_ingress else "updated"
    if existing_ingress:
        console.warn(
            "Existing tunnel ingress will be REPLACED by PUT (it replaces all ingress rules): "
            f"current rules: {describe_ingress_rules(existing_ingress)}"
        )
    if dry_run:
        console.plan(
            f"Tunnel ingress: would {status} (PUT replaces all ingress rules) — "
            f"{cfg.domain} → {cfg.service_url}, then http_status:404"
        )
        console.plan(f"PUT {path}")
        console.indent_block(format_json(payload))
        return f"planned-{status}"

    client.request(
        "PUT",
        path,
        json_body=payload,
        permission=PERM_TUNNEL_EDIT,
        operation="update the tunnel ingress configuration",
        zone=cfg.root_zone,
        account=account,
    )
    console.ok(
        "Tunnel ingress",
        status,
        f"PUT {path} (replaces all ingress rules; warp-routing is not sent)",
    )
    return status


# ---------------------------------------------------------------------------
# Step: Access app + reusable allow policy + Managed OAuth
# ---------------------------------------------------------------------------


@dataclass
class AccessOutcome:
    app_id: str | None
    aud: str | None
    aud_pending: bool
    policy_id: str | None
    app_status: str
    policy_status: str


def _fetch_app_aud(
    client: CloudflareClient, cfg: Config, zone: ZoneInfo, app_id: str
) -> str | None:
    app = client.request(
        "GET",
        f"/accounts/{zone.account_id}/access/apps/{app_id}",
        permission=PERM_ACCESS_APPS,
        operation="read the Access application",
        zone=cfg.root_zone,
        account=_account_label(zone),
    )
    return _extract_aud(app)


def _require_aud(aud: str | None, cfg: Config, app_id: str) -> str:
    if aud:
        return aud
    raise SetupError(
        f"Access application {app_id} was saved, but Cloudflare did not return an aud (AUD) tag.\n"
        f"Open Zero Trust → Access controls → Applications → {cfg.app_name} → Overview, copy the "
        f"Application Audience (AUD) tag, set CF_ACCESS_AUD=<aud> in {cfg.env_file}, then re-run."
    )


def reconcile_access(
    client: CloudflareClient,
    cfg: Config,
    zone: ZoneInfo,
    console: Reporter,
    *,
    dry_run: bool,
) -> AccessOutcome:
    account = _account_label(zone)
    account_id = zone.account_id
    apps_path = f"/accounts/{account_id}/access/apps"
    policies_path = f"/accounts/{account_id}/access/policies"
    common: dict[str, Any] = {
        "permission": PERM_ACCESS_APPS,
        "zone": cfg.root_zone,
        "account": account,
    }

    apps = client.list_all(
        apps_path,
        per_page=100,
        operation="list Access applications",
        **common,
    )
    app, other_apps = find_access_app(apps, cfg.domain)
    for other in other_apps:
        console.warn(
            f"Multiple Access applications match {cfg.domain}; using {app.get('id') if app else '?'} "
            f"({app.get('name') if app else '?'}) and leaving {other.get('id')} ({other.get('name')}) untouched."
        )

    reusable = client.list_all(
        policies_path,
        per_page=100,
        operation="list Access reusable policies",
        **common,
    )
    reusable_by_id: dict[str, dict[str, Any]] = {
        policy["id"]: policy
        for policy in reusable
        if isinstance(policy, dict) and isinstance(policy.get("id"), str)
    }
    canonical_candidates = [
        policy
        for policy in reusable
        if isinstance(policy, dict) and policy.get("name") == cfg.policy_name
    ]
    canonical_policy = canonical_candidates[0] if canonical_candidates else None
    if len(canonical_candidates) > 1:
        console.warn(
            f"Found {len(canonical_candidates)} reusable policies named {cfg.policy_name!r}; "
            f"using {canonical_candidates[0].get('id')} and ignoring the others."
        )

    attached = _resolve_attached_policies(app, reusable_by_id)
    matching_ids: set[str] = set()
    for policy in attached:
        if _policy_has_details(policy) and policy_matches_email_allow(policy, cfg.allowed_email):
            matching_ids.add(str(policy["id"]))
    matching = [p for p in attached if str(p.get("id")) in matching_ids]
    others = [p for p in attached if str(p.get("id")) not in matching_ids]

    reusable_ids = set(reusable_by_id)
    matching_sorted = sorted(
        matching,
        key=lambda p: (_policy_rank(p, cfg, reusable_ids), -_precedence_sort_key(p)[0]),
        reverse=True,
    )
    chosen: dict[str, Any] | None = matching_sorted[0] if matching_sorted else None
    detached: list[dict[str, Any]] = list(matching_sorted[1:]) if chosen is not None else []

    policy_id: str | None = None
    policy_is_reusable = False
    managed_policy: dict[str, Any] | None = None
    policy_status = "unchanged"

    if chosen is not None:
        chosen_id = str(chosen["id"])
        chosen_reusable = chosen_id in reusable_by_id
        chosen_canonical = chosen.get("name") == cfg.policy_name
        chosen_exact = policy_is_exact_email_allow(chosen, cfg.allowed_email)
        if chosen_exact:
            policy_id = chosen_id
            policy_is_reusable = chosen_reusable
            managed_policy = chosen
            console.ok(f"Access policy {describe_policy(chosen)}", "unchanged")
        elif chosen_reusable and chosen_canonical:
            policy_id = chosen_id
            policy_is_reusable = True
            body = desired_policy_body(cfg, include_empty_restrictions=True)
            managed_policy = {**chosen, **body}
            if dry_run:
                policy_status = "planned-update"
                console.plan(f"Access policy {describe_policy(chosen)}: would update")
                console.plan(f"PUT {policies_path}/{policy_id}")
                console.indent_block(format_json(body))
            else:
                client.request(
                    "PUT",
                    f"{policies_path}/{policy_id}",
                    json_body=body,
                    operation="update the Access reusable policy",
                    **common,
                )
                policy_status = "updated"
                console.ok(f"Access policy {describe_policy(managed_policy)}", "updated")
        else:
            # Do not rewrite someone else's reusable policy or a legacy policy in place:
            # create/reuse our canonical reusable policy and detach this one below.
            detached.insert(0, chosen)
            chosen = None

    if chosen is None:
        if canonical_policy is not None:
            policy_id = canonical_policy["id"]
            policy_is_reusable = True
            body = desired_policy_body(cfg, include_empty_restrictions=True)
            managed_policy = {**canonical_policy, **body}
            if policy_is_exact_email_allow(canonical_policy, cfg.allowed_email):
                policy_status = "unchanged"
                console.ok(f"Access policy {describe_policy(canonical_policy)}", "unchanged")
            elif dry_run:
                policy_status = "planned-update"
                console.plan(f"Access policy {describe_policy(canonical_policy)}: would update")
                console.plan(f"PUT {policies_path}/{policy_id}")
                console.indent_block(format_json(body))
            else:
                client.request(
                    "PUT",
                    f"{policies_path}/{policy_id}",
                    json_body=body,
                    operation="update the Access reusable policy",
                    **common,
                )
                policy_status = "updated"
                console.ok(f"Access policy {describe_policy(managed_policy)}", "updated")
        else:
            body = desired_policy_body(cfg, include_empty_restrictions=False)
            policy_is_reusable = True
            if dry_run:
                policy_id = None
                policy_status = "planned-create"
                managed_policy = {"id": "<new-policy-id>", **body}
                console.plan(f"Access policy {cfg.policy_name!r}: would create")
                console.plan(f"POST {policies_path}")
                console.indent_block(format_json(body))
            else:
                created = client.request(
                    "POST",
                    policies_path,
                    json_body=body,
                    operation="create the Access reusable policy",
                    **common,
                )
                if not isinstance(created, dict) or not isinstance(created.get("id"), str) or not created["id"]:
                    raise SetupError("Cloudflare created the Access policy but did not return its id.")
                policy_id = created["id"]
                managed_policy = dict(created)
                managed_policy.setdefault("name", cfg.policy_name)
                managed_policy.setdefault("decision", "allow")
                managed_policy.setdefault("include", body["include"])
                policy_status = "created"
                console.ok(f"Access policy {describe_policy(managed_policy)}", "created")

    assert managed_policy is not None
    managed_id = policy_id if policy_id is not None else str(managed_policy.get("id"))
    # If the managed policy was previously attached but did not match the allowed email
    # (for example ALLOWED_EMAIL changed and we updated our canonical reusable policy in
    # place), drop it from the "other policies" list so it is not duplicated on the app.
    others = [p for p in others if str(p.get("id")) != managed_id]

    # Warnings about policies this script did not create / is dropping.
    for policy in detached:
        console.warn(
            f"Removing extra matching policy {describe_policy(policy)} from the application to keep exactly "
            f"one allow policy for {cfg.allowed_email}."
        )
    for policy in others:
        if policy_is_broad_allow(policy):
            console.warn(
                f"Broad allow policy detected: {describe_policy(policy)} includes 'everyone'. This script did "
                "not create or remove it; review it in Zero Trust → Access controls → Policies."
            )
    if others:
        described = ", ".join(describe_policy(p) for p in others)
        console.warn(
            f"Application keeps existing policies not managed by this script: {described}. "
            "Remove them manually if they should no longer grant access."
        )
    if (
        app is not None
        and policy_is_reusable
        and any(str(p.get("id")) not in reusable_by_id for p in others)
    ):
        console.warn(
            "Application also has legacy app-scoped policies. Cloudflare recommends migrating them to reusable "
            "policies; this script preserves them inline when updating the app."
        )

    reusable_ids_for_refs = set(reusable_by_id)
    if policy_is_reusable:
        reusable_ids_for_refs.add(managed_id)

    desired_refs: list[dict[str, Any]] = [
        _policy_ref_for_put(managed_policy, 1, reusable_ids_for_refs)
    ]
    preserved = sorted(others, key=_precedence_sort_key)
    for precedence, policy in enumerate(preserved, start=2):
        desired_refs.append(_policy_ref_for_put(policy, precedence, reusable_ids_for_refs))
    # Ensure the managed id is the one used (for dry-run placeholder too).
    desired_refs[0]["id"] = managed_id

    def arrangement(refs: Sequence[Mapping[str, Any]]) -> list[tuple[str, int]]:
        pairs: list[tuple[str, int]] = []
        for ref in refs:
            precedence = ref.get("precedence")
            pairs.append((str(ref.get("id")), precedence if isinstance(precedence, int) else 10**6))
        return sorted(pairs, key=lambda pair: (pair[1], pair[0]))

    policies_changed = arrangement(
        [{"id": p.get("id"), "precedence": p.get("precedence")} for p in attached]
    ) != arrangement(desired_refs)

    app_base = desired_app_body(
        cfg, extra_allowed_uris=_existing_extra_allowed_uris(app)
    )

    if app is None:
        payload = {**app_base, "policies": desired_refs}
        if dry_run:
            console.plan(f"Access application {cfg.app_name!r}: would create (self_hosted, Managed OAuth enabled)")
            console.plan(f"POST {apps_path}")
            console.indent_block(format_json(payload))
            return AccessOutcome(
                app_id=None,
                aud=None,
                aud_pending=True,
                policy_id=policy_id,
                app_status="planned-create",
                policy_status=policy_status,
            )
        created_app = client.request(
            "POST",
            apps_path,
            json_body=payload,
            operation="create the Access application",
            **common,
        )
        if not isinstance(created_app, dict) or not isinstance(created_app.get("id"), str) or not created_app["id"]:
            raise SetupError("Cloudflare created the Access application but did not return its id.")
        app_id = created_app["id"]
        aud = _extract_aud(created_app) or _fetch_app_aud(client, cfg, zone, app_id)
        aud = _require_aud(aud, cfg, app_id)
        console.ok(
            "Access application",
            "created",
            f"{cfg.app_name!r} (id {app_id}, aud {aud})",
        )
        return AccessOutcome(
            app_id=app_id,
            aud=aud,
            aud_pending=False,
            policy_id=policy_id,
            app_status="created",
            policy_status=policy_status,
        )

    app_id = str(app["id"])
    mismatches = app_mismatches(app, cfg)

    if not mismatches and not policies_changed:
        aud = _extract_aud(app)
        if aud is None:
            aud = _fetch_app_aud(client, cfg, zone, app_id)
        if dry_run and aud is None:
            console.warn(
                f"Access application {cfg.app_name!r} response did not include its AUD; it would be read from the app."
            )
        if not dry_run:
            aud = _require_aud(aud, cfg, app_id)
        console.ok("Access application", "unchanged", f"{cfg.app_name!r} (id {app_id})")
        return AccessOutcome(
            app_id=app_id,
            aud=aud,
            aud_pending=aud is None,
            policy_id=policy_id,
            app_status="unchanged",
            policy_status=policy_status,
        )

    changes: list[str] = []
    if mismatches:
        changes.append("fields: " + ", ".join(mismatches))
    if policies_changed:
        changes.append("policies")
    change_text = "; ".join(changes)
    payload = {**app_base, "policies": desired_refs}

    if dry_run:
        aud = _extract_aud(app)
        if aud is None:
            aud = _fetch_app_aud(client, cfg, zone, app_id)
        console.plan(f"Access application {cfg.app_name!r}: would update ({change_text})")
        console.plan(f"PUT {apps_path}/{app_id}")
        console.indent_block(format_json(payload))
        return AccessOutcome(
            app_id=app_id,
            aud=aud,
            aud_pending=aud is None,
            policy_id=policy_id,
            app_status="planned-update",
            policy_status=policy_status,
        )

    updated_app = client.request(
        "PUT",
        f"{apps_path}/{app_id}",
        json_body=payload,
        operation="update the Access application",
        **common,
    )
    aud = _extract_aud(updated_app) or _fetch_app_aud(client, cfg, zone, app_id)
    aud = _require_aud(aud, cfg, app_id)
    console.ok(
        "Access application",
        "updated",
        f"{cfg.app_name!r} ({change_text}) (id {app_id}, aud {aud})",
    )
    return AccessOutcome(
        app_id=app_id,
        aud=aud,
        aud_pending=False,
        policy_id=policy_id,
        app_status="updated",
        policy_status=policy_status,
    )


# ---------------------------------------------------------------------------
# Step: .env update
# ---------------------------------------------------------------------------


def apply_env_updates(
    cfg: Config,
    console: Reporter,
    *,
    team_domain: str | None,
    aud: str | None,
    aud_pending: bool,
    dry_run: bool,
    account_id: str | None = None,
) -> None:
    updates: dict[str, str] = {}
    if team_domain:
        updates["CF_TEAM_DOMAIN"] = team_domain
    if aud:
        updates["CF_ACCESS_AUD"] = aud
    if account_id:
        # Non-secret account ID; Wrangler tunnel commands need it with the token
        # and scripts/dev.sh reads it from .env.
        updates["CLOUDFLARE_ACCOUNT_ID"] = account_id

    env_path = cfg.env_file
    if not env_path.is_file():
        if dry_run:
            if updates:
                for key, value in updates.items():
                    console.plan(f"would write {key}={value} to {env_path} (file does not exist yet)")
            else:
                console.plan(
                    f"env file {env_path} does not exist; write CF_TEAM_DOMAIN / CF_ACCESS_AUD / "
                    "CLOUDFLARE_ACCOUNT_ID after it is created"
                )
            if aud_pending:
                console.plan("CF_ACCESS_AUD will be written once the Access application exists")
            console.plan("A real run needs the env file first: cp .env.example .env")
            return
        raise SetupError(
            f"Env file not found: {env_path}. Create it first with `cp .env.example .env` "
            "or pass --env-file PATH."
        )

    try:
        current = {
            key: value for key, value in dotenv_values(env_path).items() if isinstance(value, str)
        }
    except (OSError, UnicodeDecodeError) as exc:
        raise SetupError(f"Could not read env file {env_path}: {exc}") from exc

    changes = {key: value for key, value in updates.items() if current.get(key) != value}

    if dry_run:
        if changes:
            for key, value in changes.items():
                old = current.get(key)
                if old:
                    console.plan(f"would update {key} in {env_path.name} (was {old!r} → {value!r})")
                else:
                    console.plan(f"would add {key}={value} to {env_path.name}")
        else:
            console.ok(".env", "unchanged", f"{env_path} (dry-run; nothing to change)")
        if aud_pending:
            console.plan(
                "CF_ACCESS_AUD is not known yet; it would be captured from the Access app response and "
                f"written to {env_path.name}"
            )
        return

    if not changes:
        console.ok(".env", "unchanged", f"{env_path} already up to date")
        return

    update_env_file(env_path, updates)
    changed_keys = ", ".join(changes.keys())
    console.ok(".env", "updated", f"{changed_keys} written atomically to {env_path}")


# ---------------------------------------------------------------------------
# Offline plan + next steps
# ---------------------------------------------------------------------------


def print_offline_plan(cfg: Config, console: Reporter, *, skip_tunnel_create: bool) -> None:
    console.line("Offline plan (CLOUDFLARE_API_TOKEN is not set — no API calls were made, nothing was changed).")
    console.line()

    console.line("[1/8] Zone and account")
    console.plan(f"GET /zones?name={cfg.root_zone} (exact match) → discover zone_id and account_id")
    if cfg.zone_id_override and cfg.account_id_override:
        console.plan(
            f"overrides present: CLOUDFLARE_ZONE_ID={cfg.zone_id_override}, "
            f"CLOUDFLARE_ACCOUNT_ID={cfg.account_id_override}"
        )

    console.line("\n[2/8] Team domain")
    if cfg.team_domain:
        console.plan(f"CF_TEAM_DOMAIN already set: {cfg.team_domain}")
    else:
        console.plan(
            "CF_TEAM_DOMAIN is blank/placeholder → GET /accounts/<account_id>/access/organizations → "
            "write CF_TEAM_DOMAIN=https://<auth_domain>"
        )

    console.line("\n[3/8] DNS preflight (read-only)")
    console.plan(f"GET /zones/<zone_id>/dns_records?name={cfg.domain}")
    console.plan("abort with remediation if non-CNAME records (A/AAAA/etc.) exist at this name")

    console.line("\n[4/8] Tunnel")
    if skip_tunnel_create:
        console.plan("--skip-tunnel-create: skip Wrangler and require the tunnel to exist")
    else:
        console.plan(f"run: {' '.join(wrangler_list_command())}")
        console.plan(f"if absent, run: {' '.join(wrangler_create_command(cfg.tunnel_name))}")
    console.plan(
        f"GET /accounts/<account_id>/cfd_tunnel?name={cfg.tunnel_name}&is_deleted=false → tunnel_id"
    )

    console.line("\n[5/8] Tunnel ingress configuration (PUT replaces all ingress rules)")
    console.plan("GET /accounts/<account_id>/cfd_tunnel/<tunnel_id>/configurations")
    console.plan("if different: PUT /accounts/<account_id>/cfd_tunnel/<tunnel_id>/configurations")
    console.indent_block(format_json(desired_ingress_payload(cfg)))

    console.line("\n[6/8] DNS record")
    console.plan(f"GET /zones/<zone_id>/dns_records?name={cfg.domain}")
    dns_payload = {
        "type": "CNAME",
        "name": cfg.domain,
        "content": "<tunnel_id>.cfargotunnel.com",
        "ttl": 1,
        "proxied": True,
    }
    console.plan("if absent: POST /zones/<zone_id>/dns_records")
    console.plan("if a CNAME exists with different content/proxied: PUT /zones/<zone_id>/dns_records/<record_id>")
    console.indent_block(format_json(dns_payload))
    console.plan("conflicting non-CNAME records are never deleted; the script aborts instead")

    console.line("\n[7/8] Access application, allow policy and Managed OAuth")
    console.plan("GET /accounts/<account_id>/access/apps (paginated) → find app for " + cfg.domain)
    console.plan("GET /accounts/<account_id>/access/policies (paginated) → find reusable allow policy")
    console.plan("if absent: POST /accounts/<account_id>/access/policies")
    console.indent_block(format_json(desired_policy_body(cfg)))
    console.plan("if absent: POST /accounts/<account_id>/access/apps; if present: PUT /accounts/<account_id>/access/apps/<app_id>")
    console.indent_block(
        format_json(
            {
                **desired_app_body(cfg),
                "policies": [{"id": "<policy_id>", "precedence": 1}],
            }
        )
    )
    console.plan("capture aud from the app response → CF_ACCESS_AUD")

    console.line("\n[8/8] Write env file (skipped in dry-run / offline plan)")
    console.plan(
        f"update CF_TEAM_DOMAIN, CF_ACCESS_AUD and CLOUDFLARE_ACCOUNT_ID in {cfg.env_file}, preserving all comments"
    )
    if not cfg.env_file.is_file():
        console.plan(f"env file {cfg.env_file} does not exist yet: cp .env.example .env")

    console.line()
    console.line("Before the real run:")
    console.line("  1. Copy the example if you have not yet: cp .env.example .env")
    console.line(
        f"  2. Create a Cloudflare API token at {TOKEN_DASHBOARD_URL}"
    )
    console.line("     (My Profile → API Tokens → Create Token → Create Custom Token) and export it:")
    console.line("       export CLOUDFLARE_API_TOKEN=...")
    console.line(f"     (or put CLOUDFLARE_API_TOKEN=... in {cfg.env_file}; the file is gitignored).")
    console.line("  3. Install Node.js (provides npx) for Wrangler, unless the tunnel already exists")
    console.line("     and you pass --skip-tunnel-create.")
    console.line()
    console.line("Required API token permissions:")
    console.line(format_token_checklist(zone=cfg.root_zone, account=None, indent="  "))


def print_next_steps(cfg: Config, console: Reporter, *, dry_run: bool) -> None:
    console.line()
    console.line("Next steps" + (" (after running the real setup without --dry-run):" if dry_run else ":"))
    console.line("  1. Start the local MCP server and Cloudflare tunnel together:")
    console.line("       bash scripts/dev.sh")
    console.line(
        f"     (dev.sh runs the MCP server and `npx --yes wrangler tunnel run {cfg.tunnel_name}`; keep it running.)"
    )
    console.line(f"  2. Connect your MCP client to: {cfg.mcp_url}")
    console.line(
        f"     Cloudflare Access handles OAuth; only {cfg.allowed_email} can sign in "
        "(leave Client ID / Client Secret blank where a client asks for them)."
    )
    console.line("  3. Verify Access is intercepting requests:")
    console.line(f"       curl -sS -o /dev/null -w '%{{http_code}}\\n' {cfg.mcp_url}")
    console.line("     Expect 302, 401 or 403 (an Access login/OAuth challenge), not 404 or 530.")
    console.line()
    console.line(f"MCP URL: {cfg.mcp_url}")


# ---------------------------------------------------------------------------
# Orchestration + CLI
# ---------------------------------------------------------------------------


def print_header(cfg: Config, console: Reporter, *, dry_run: bool) -> None:
    env_note = "" if cfg.env_file.is_file() else " (missing)"
    if cfg.team_domain:
        team_text = cfg.team_domain
    elif cfg.team_domain_is_placeholder:
        team_text = "(placeholder/missing — will auto-discover)"
    else:
        team_text = "(missing — will auto-discover)"
    console.line("Cloudflare setup for local-gemini-mcp")
    console.line(f"  MCP URL:       {cfg.mcp_url}")
    console.line(f"  Zone / domain: {cfg.root_zone} / {cfg.domain}")
    console.line(f"  Allowed email: {cfg.allowed_email}")
    console.line(f"  Tunnel:        {cfg.tunnel_name} → {cfg.service_url}")
    console.line(f"  Team domain:   {team_text}")
    console.line(f"  Env file:      {cfg.env_file}{env_note}")
    console.line(f"  API token:     {'configured (hidden)' if cfg.api_token else 'NOT SET'}")
    console.line(f"  Mode:          {'dry-run (no Cloudflare or .env changes)' if dry_run else 'apply'}")


def run_setup(
    cfg: Config,
    *,
    dry_run: bool,
    skip_tunnel_create: bool,
    console: Reporter,
    transport: httpx.BaseTransport | None = None,
    runner: CommandRunner | None = None,
    which: WhichFunc | None = None,
) -> int:
    print_header(cfg, console, dry_run=dry_run)
    console.line()

    if not cfg.api_token:
        if dry_run:
            print_offline_plan(cfg, console, skip_tunnel_create=skip_tunnel_create)
            print_next_steps(cfg, console, dry_run=True)
            return 0
        raise ConfigError(
            "CLOUDFLARE_API_TOKEN is not set, so the Cloudflare setup cannot run.\n\n"
            f"Create a token at {TOKEN_DASHBOARD_URL} (My Profile → API Tokens → Create Token → "
            "Create Custom Token) and either export it in your shell or put it in your .env:\n"
            "  export CLOUDFLARE_API_TOKEN=...\n"
            "Never commit the token; .env is gitignored.\n\n"
            "Required API token permissions:\n"
            + format_token_checklist(zone=cfg.root_zone, account=None, indent="  ")
        )

    if not dry_run:
        ensure_env_file_writable(cfg.env_file)

    effective_runner: CommandRunner = runner or default_command_runner
    effective_which: WhichFunc = which or shutil.which

    with CloudflareClient(cfg.api_token, transport=transport) as client:
        console.step(1, 8, "Zone and account")
        zone = discover_zone_and_account(client, cfg, console)

        console.step(2, 8, "Team domain")
        team_domain, _discovered = resolve_team_domain(client, cfg, zone, console, dry_run=dry_run)

        console.step(3, 8, "DNS preflight")
        records = preflight_dns(client, cfg, zone, console)

        console.step(4, 8, "Tunnel (Wrangler + API lookup)")
        tunnel_id = ensure_tunnel(
            client,
            cfg,
            zone,
            console,
            dry_run=dry_run,
            skip_tunnel_create=skip_tunnel_create,
            runner=effective_runner,
            which=effective_which,
        )

        console.step(5, 8, "Tunnel ingress configuration")
        reconcile_tunnel_config(client, cfg, zone, tunnel_id, console, dry_run=dry_run)

        console.step(6, 8, "DNS record")
        reconcile_dns_record(client, cfg, zone, tunnel_id, records, console, dry_run=dry_run)

        console.step(7, 8, "Access application, policy and Managed OAuth")
        access = reconcile_access(client, cfg, zone, console, dry_run=dry_run)

        console.step(8, 8, "Env file")
        apply_env_updates(
            cfg,
            console,
            team_domain=team_domain,
            aud=access.aud,
            aud_pending=access.aud_pending,
            dry_run=dry_run,
            account_id=zone.account_id,
        )

    if dry_run:
        console.line()
        console.line("Dry-run complete: no Cloudflare resources were changed and .env was not written.")
    print_next_steps(cfg, console, dry_run=dry_run)
    return 0


EPILOG = f"""\
examples:
  # Offline plan (no token needed, exit 0)
  uv run python scripts/setup_cloudflare.py --dry-run

  # Dry-run with read-only discovery using a token from your shell or .env
  uv run python scripts/setup_cloudflare.py --dry-run

  # Apply everything and write CF_TEAM_DOMAIN / CF_ACCESS_AUD / CLOUDFLARE_ACCOUNT_ID to .env
  CLOUDFLARE_API_TOKEN=... uv run python scripts/setup_cloudflare.py

  # Tunnel already created manually (no npx/Wrangler needed)
  uv run python scripts/setup_cloudflare.py --skip-tunnel-create

  # Use a different env file
  uv run python scripts/setup_cloudflare.py --env-file /path/to/.env

Required API token permissions (Cloudflare dashboard -> My Profile -> API Tokens):
{format_token_checklist(zone="<ROOT_ZONE>", account="<account owning the zone>")}
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="setup_cloudflare.py",
        description=(
            "Idempotently provision Cloudflare Tunnel ingress, DNS, and Access "
            "(Managed OAuth) for local-gemini-mcp, and write CF_TEAM_DOMAIN / CF_ACCESS_AUD / "
            "CLOUDFLARE_ACCOUNT_ID to .env."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Plan only: no mutating Cloudflare calls and no .env writes. Uses the token for read-only "
            "discovery when available; without a token prints an offline plan and exits 0."
        ),
    )
    parser.add_argument(
        "--env-file",
        metavar="PATH",
        default=None,
        help=(
            "Path to the .env file (default: <project root>/.env). Real environment variables take "
            "precedence over values in this file."
        ),
    )
    parser.add_argument(
        "--skip-tunnel-create",
        action="store_true",
        help=(
            "Skip `npx wrangler tunnel list/create`; require the tunnel to already exist and look it up "
            "through the Cloudflare API."
        ),
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
    runner: CommandRunner | None = None,
    which: WhichFunc | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    console = Reporter(out=out, err=err)
    env_file = Path(args.env_file).expanduser() if args.env_file else DEFAULT_ENV_FILE
    token: str | None = None
    try:
        cfg = load_config(env_file, environ=environ)
        token = cfg.api_token
        return run_setup(
            cfg,
            dry_run=bool(args.dry_run),
            skip_tunnel_create=bool(args.skip_tunnel_create),
            console=console,
            transport=transport,
            runner=runner,
            which=which,
        )
    except SetupError as exc:
        console.error(redact(str(exc), token))
        return 2 if isinstance(exc, ConfigError) else 1
    except KeyboardInterrupt:
        console.error("Interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
