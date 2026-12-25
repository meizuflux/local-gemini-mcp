#!/usr/bin/env python3
"""Pre-flight helper for scripts/bootstrap.sh.

Usage: python scripts/_bootstrap_config.py ENV_FILE [WORKSPACE_ARG] [CALLER_PWD]

Checks that CLOUDFLARE_API_TOKEN is available (real environment beats .env) and
that WORKSPACE_ROOT resolves to an existing directory other than '/'. Persists
the resolved WORKSPACE_ROOT into ENV_FILE (atomically, preserving comments) and
prints it on stdout.

Exit codes: 3 = token missing, 4 = workspace missing/invalid.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from dotenv import dotenv_values

sys.path.insert(0, str(Path(__file__).resolve().parent))
import setup_cloudflare as setup  # noqa: E402

PLACEHOLDER_WORKSPACE = "/absolute/path/to/your/repo"


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: _bootstrap_config.py ENV_FILE [WORKSPACE_ARG] [CALLER_PWD]", file=sys.stderr)
        return 2

    env_file = Path(argv[0]).expanduser()
    arg_workspace = argv[1].strip() if len(argv) > 1 else ""
    caller_pwd = Path(argv[2]) if len(argv) > 2 and argv[2] else Path.cwd()

    try:
        file_values = {
            key: value for key, value in dotenv_values(env_file).items() if isinstance(value, str)
        }
    except Exception:
        file_values = {}

    # Real environment wins over .env, matching setup_cloudflare.py and the server.
    token = os.environ.get("CLOUDFLARE_API_TOKEN")
    if token is None or not token.strip():
        token = file_values.get("CLOUDFLARE_API_TOKEN", "")
    if not token.strip():
        return 3

    raw_workspace = (
        arg_workspace
        or os.environ.get("WORKSPACE_ROOT", "").strip()
        or file_values.get("WORKSPACE_ROOT", "").strip()
    )
    if (
        not raw_workspace
        or raw_workspace == PLACEHOLDER_WORKSPACE
        or "<" in raw_workspace
        or ">" in raw_workspace
    ):
        return 4

    candidate = Path(raw_workspace).expanduser()
    if not candidate.is_absolute():
        candidate = caller_pwd / candidate
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return 4
    if not resolved.is_dir() or resolved == Path("/"):
        return 4

    if file_values.get("WORKSPACE_ROOT") != str(resolved):
        setup.update_env_file(env_file, {"WORKSPACE_ROOT": str(resolved)})

    print(resolved)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
