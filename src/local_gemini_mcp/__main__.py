"""CLI entry point for the local Gemini MCP server."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import uvicorn

from .audit import AuditLogger
from .config import ConfigError, Settings
from .server import BIND_HOST, HEALTH_PATH, MCP_PATH, create_app

INSECURE_BANNER = """\
================================================================================
!!! WARNING: --insecure-local-dev IS ENABLED !!!
!!! Cloudflare Access JWT verification is DISABLED.                         !!!
!!! This process only binds to 127.0.0.1 and must NEVER be exposed through   !!!
!!! a Cloudflare Tunnel, reverse proxy, or port forward. Use it strictly     !!!
!!! for local smoke tests.                                                   !!!
================================================================================
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="local-gemini-mcp",
        description=(
            "Local MCP server for Gemini Custom Apps. Binds 127.0.0.1 only and verifies "
            "Cloudflare Access Cf-Access-Jwt-Assertion tokens on every route except /healthz."
        ),
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help="Path to a dotenv file (default: <project>/.env). Real env vars take precedence.",
    )
    parser.add_argument(
        "--insecure-local-dev",
        action="store_true",
        help=(
            "DANGER: disable Cf-Access-Jwt-Assertion verification for local smoke testing. "
            "Still binds only to 127.0.0.1. Never use with a tunnel."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # The listener is intentionally not configurable: local-only, always.
    bind_host = BIND_HOST
    if bind_host != "127.0.0.1":
        raise RuntimeError("Refusing to bind anywhere except 127.0.0.1")

    try:
        settings = Settings.from_process_env(args.env_file)
        settings.validate_for_serving(insecure_local_dev=args.insecure_local_dev)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    if args.insecure_local_dev:
        print(INSECURE_BANNER, file=sys.stderr, flush=True)

    try:
        audit = AuditLogger(settings.audit_log_path)
    except OSError as exc:
        print(f"Could not initialize audit log at {settings.audit_log_path}: {exc}", file=sys.stderr)
        return 2

    try:
        app = create_app(settings, insecure_local_dev=args.insecure_local_dev, audit=audit)
    except (ConfigError, ValueError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        audit.close()
        return 2

    auth_mode = "INSECURE (no JWT verification)" if args.insecure_local_dev else "Cloudflare Access RS256 JWT"
    exposure = (
        "local-only (tunnel must not be used in insecure mode)"
        if args.insecure_local_dev
        else f"public: https://{settings.domain}{MCP_PATH}"
    )
    print(
        f"local-gemini-mcp listening on http://{bind_host}:{settings.local_port}{MCP_PATH} "
        f"(health: {HEALTH_PATH}) | auth: {auth_mode} | workspace: {settings.workspace_root} | "
        f"mode: {'read-only' if settings.read_only else 'read/write'} | {exposure}",
        file=sys.stderr,
        flush=True,
    )
    uvicorn.run(
        app,
        host=bind_host,
        port=settings.local_port,
        log_level=settings.log_level.lower(),
        access_log=False,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
