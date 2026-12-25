#!/usr/bin/env bash
#
# scripts/bootstrap.sh - first-run bootstrap for local-gemini-mcp.
#
# Collapses the manual "getting ready" sequence into one command:
#   1. Creates .env from .env.example if it does not exist yet.
#   2. Validates WORKSPACE_ROOT (argument, exported env var, or existing .env)
#      and persists the resolved absolute path into .env.
#   3. Verifies CLOUDFLARE_API_TOKEN is available (exported or in .env). If it
#      is missing in an interactive terminal, opens the Cloudflare API Tokens
#      page once, prompts for the token with hidden input, and saves it to the
#      gitignored .env (mode 600) after provisioning succeeds.
#   4. Runs `uv sync`.
#   5. Runs scripts/setup_cloudflare.py (tunnel, ingress, DNS, Access + Managed
#      OAuth, writes CF_TEAM_DOMAIN / CF_ACCESS_AUD / CLOUDFLARE_ACCOUNT_ID).
#   6. execs scripts/dev.sh so the MCP server + Wrangler tunnel start in this
#      same terminal (Ctrl-C still cleans both up).
#
# Usage:
#   scripts/bootstrap.sh [--setup-only] [WORKSPACE_ROOT]
#
# Prerequisites:
#   - uv, Node.js (npx), curl, git.
#   - A scoped Cloudflare API token: either export CLOUDFLARE_API_TOKEN="..."
#     or let the interactive prompt collect it. Required permissions:
#     Zone:Read, DNS:Edit, Account Cloudflare Tunnel:Edit, Account Access:
#     Apps and Policies:Edit, and (for team-domain discovery) Account Access:
#     Organizations, Identity Providers, and Groups:Read.
#
# This script never prints or logs the API token. The prompted token is saved
# only to the gitignored .env (chmod 600) after setup succeeds; dev.sh forwards
# it only to Wrangler, never to the MCP server.
# Set BOOTSTRAP_NO_OPEN=1 to skip opening the dashboard page automatically.

set -Eeuo pipefail

SCRIPT_NAME="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
ENV_FILE="${ENV_FILE:-${PROJECT_ROOT}/.env}"
EXAMPLE_FILE="${PROJECT_ROOT}/.env.example"
UV_BIN="${UV_BIN:-uv}"
CALLER_PWD="$PWD"

info() { printf '[bootstrap] %s\n' "$*" >&2; }
warn() { printf '[bootstrap] WARN: %s\n' "$*" >&2; }
err()  { printf '[bootstrap] ERROR: %s\n' "$*" >&2; }

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} [--setup-only] [--help] [WORKSPACE_ROOT]

One-command first-run setup: creates .env if needed, syncs Python dependencies,
prompts for a Cloudflare API token if needed (hidden input), provisions
Cloudflare (tunnel, ingress, DNS, Access Managed OAuth), and starts the local
MCP server + Cloudflare tunnel. The prompted token is saved to the gitignored
.env (mode 600) after setup succeeds.

Arguments:
  WORKSPACE_ROOT   Absolute path (or path relative to your current directory) of
                   the repository Gemini may access. Required on first run unless
                   WORKSPACE_ROOT is already exported or set in .env.

Options:
  --setup-only     Provision and write .env, but do not start dev.sh afterward.
  -h, --help       Show this help and exit.

Typical first run (no export needed):
  ${SCRIPT_NAME} /absolute/path/to/your/repo

Non-interactive / CI run:
  export CLOUDFLARE_API_TOKEN="..."
  ${SCRIPT_NAME} --setup-only /absolute/path/to/your/repo

Token permissions needed (create at https://dash.cloudflare.com/profile/api-tokens):
  Zone:Read, DNS:Edit, Account Cloudflare Tunnel:Edit, Account Access: Apps and
  Policies:Edit, and Account Access: Organizations, Identity Providers, and
  Groups:Read (team-domain discovery). Account resources: the account that owns
  ROOT_ZONE; Zone resources: ROOT_ZONE.
EOF
}

show_token_help() {
  cat >&2 <<'EOF'
[bootstrap] CLOUDFLARE_API_TOKEN is not set (checked your environment and .env).
[bootstrap]
[bootstrap] One-time dashboard step:
[bootstrap]   1. Open https://dash.cloudflare.com/profile/api-tokens
[bootstrap]      -> Create Token -> Create Custom Token.
[bootstrap]   2. Add permissions:
[bootstrap]        Zone    | Zone                                                  | Read
[bootstrap]        Zone    | DNS                                                   | Edit
[bootstrap]        Account | Cloudflare Tunnel                                     | Edit
[bootstrap]        Account | Access: Apps and Policies                             | Edit
[bootstrap]        Account | Access: Organizations, Identity Providers, and Groups | Read
[bootstrap]      Account resources: your Cloudflare account (owner of ROOT_ZONE).
[bootstrap]      Zone resources:    specific zone -> ROOT_ZONE (meizuflux.com).
[bootstrap]   3. Export it in this terminal:
[bootstrap]        export CLOUDFLARE_API_TOKEN="..."
[bootstrap]   4. Re-run this script (the workspace path is required on first run):
[bootstrap]        scripts/bootstrap.sh /absolute/path/to/your/repo
[bootstrap]
[bootstrap] You can also put CLOUDFLARE_API_TOKEN=... in .env (gitignored).
EOF
}

show_workspace_help() {
  cat >&2 <<'EOF'
[bootstrap] WORKSPACE_ROOT is missing or not a usable directory.
[bootstrap] Pass the repository Gemini may access (absolute, or relative to your current directory):
[bootstrap]     scripts/bootstrap.sh /absolute/path/to/your/repo
[bootstrap] It must already exist, be a directory, and not be '/'.
[bootstrap] Alternatively set WORKSPACE_ROOT=/absolute/path in .env and re-run.
EOF
}

# Print only the token on stdout; all instructions/prompts go to stderr.
prompt_for_token() {
  local url="https://dash.cloudflare.com/profile/api-tokens"
  local token_input=""

  cat >&2 <<EOF
[bootstrap] CLOUDFLARE_API_TOKEN is not set (checked your environment and .env).
[bootstrap] Create a Custom Token at:
[bootstrap]   ${url}
[bootstrap] with these permissions:
[bootstrap]   Zone    | Zone                                                  | Read
[bootstrap]   Zone    | DNS                                                   | Edit
[bootstrap]   Account | Cloudflare Tunnel                                     | Edit
[bootstrap]   Account | Access: Apps and Policies                             | Edit
[bootstrap]   Account | Access: Organizations, Identity Providers, and Groups | Read
[bootstrap]   Account resources: your Cloudflare account (owner of ROOT_ZONE)
[bootstrap]   Zone resources:    specific zone -> ROOT_ZONE
EOF

  if [[ -z "${BOOTSTRAP_NO_OPEN:-}" ]] && command -v open >/dev/null 2>&1; then
    if open "$url" >/dev/null 2>&1; then
      info "Opened ${url} in your browser."
    else
      info "Open ${url} to create the token."
    fi
  else
    info "Open ${url} to create the token."
  fi

  printf '[bootstrap] Paste token (hidden input; empty to cancel): ' >&2
  IFS= read -r -s token_input || true
  printf '\n' >&2
  # Strip pasted whitespace/CR/LF; API tokens contain no whitespace.
  printf '%s' "$token_input" | tr -d '[:space:]'
}


SETUP_ONLY=0
WORKSPACE_ARG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --setup-only)
      SETUP_ONLY=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      if [[ $# -gt 1 ]]; then
        err "Only one WORKSPACE_ROOT argument is accepted."
        exit 2
      fi
      if [[ $# -eq 1 ]]; then
        WORKSPACE_ARG="$1"
      fi
      break
      ;;
    -*)
      usage >&2
      err "Unknown option: $1"
      exit 2
      ;;
    *)
      if [[ -n "$WORKSPACE_ARG" ]]; then
        err "Only one WORKSPACE_ROOT argument is accepted."
        exit 2
      fi
      WORKSPACE_ARG="$1"
      ;;
  esac
  shift
done

cd -- "$PROJECT_ROOT"

if ! command -v "$UV_BIN" >/dev/null 2>&1; then
  err "'$UV_BIN' was not found. Install uv (https://docs.astral.sh/uv/) or set UV_BIN=/absolute/path/to/uv."
  exit 127
fi

if [[ ! -f "$ENV_FILE" ]]; then
  if [[ ! -f "$EXAMPLE_FILE" ]]; then
    err "Neither ${ENV_FILE} nor ${EXAMPLE_FILE} exists; cannot bootstrap."
    exit 1
  fi
  cp "$EXAMPLE_FILE" "$ENV_FILE"
  info "Created $(basename "$ENV_FILE") from .env.example"
fi

info "Syncing Python environment (uv sync)..."
if ! "$UV_BIN" sync --quiet; then
  err "uv sync failed. Fix the error above and re-run."
  exit 1
fi

# Validate token + workspace and persist WORKSPACE_ROOT, all inside a helper
# process so real environment variables take precedence over .env without
# exporting stale .env values into this shell (dev.sh must re-read the freshly
# updated .env after setup_cloudflare.py runs).
PROMPTED_TOKEN=0
run_preflight() {
  set +e
  FINAL_WORKSPACE="$("$UV_BIN" run --quiet python "${SCRIPT_DIR}/_bootstrap_config.py" "$ENV_FILE" "$WORKSPACE_ARG" "$CALLER_PWD")"
  CHECK_RC=$?
  set -e
}

run_preflight
if [[ $CHECK_RC -eq 3 ]]; then
  if [[ -t 0 ]]; then
    set +e
    TOKEN_INPUT="$(prompt_for_token)"
    PROMPT_RC=$?
    set -e
    if [[ $PROMPT_RC -ne 0 || -z "$TOKEN_INPUT" ]]; then
      printf '\n' >&2
      show_token_help
      exit 1
    fi
    export CLOUDFLARE_API_TOKEN="$TOKEN_INPUT"
    unset TOKEN_INPUT
    PROMPTED_TOKEN=1
    info "Token received. It will be saved to $(basename "$ENV_FILE") after provisioning succeeds."
    run_preflight
  else
    show_token_help
    exit 1
  fi
fi

if [[ $CHECK_RC -eq 3 ]]; then
  show_token_help
  exit 1
elif [[ $CHECK_RC -eq 4 ]]; then
  show_workspace_help
  exit 1
elif [[ $CHECK_RC -ne 0 ]]; then
  err "Pre-flight check failed (exit ${CHECK_RC}). Fix the error above and re-run."
  exit "$CHECK_RC"
fi

if [[ -z "$FINAL_WORKSPACE" || ! -d "$FINAL_WORKSPACE" ]]; then
  show_workspace_help
  exit 1
fi
info "Workspace: ${FINAL_WORKSPACE}"

info "Provisioning Cloudflare (tunnel, ingress, DNS, Access Managed OAuth)..."
if ! "$UV_BIN" run --quiet python scripts/setup_cloudflare.py --env-file "$ENV_FILE"; then
  err "Cloudflare setup failed. Fix the error above, then re-run: ${SCRIPT_NAME} ${FINAL_WORKSPACE}"
  exit 1
fi

if [[ "$PROMPTED_TOKEN" == "1" ]]; then
  if "$UV_BIN" run --quiet python "${SCRIPT_DIR}/_bootstrap_config.py" "$ENV_FILE" "" "/" --save-token >/dev/null; then
    info "Saved token to $(basename "$ENV_FILE") (gitignored, mode 600). Future runs: bash scripts/dev.sh"
  else
    warn "Could not save the token to $(basename "$ENV_FILE"); it remains exported only in this terminal."
  fi
fi

if [[ "$SETUP_ONLY" == "1" ]]; then
  info "Setup complete. Start the server and tunnel with: bash scripts/dev.sh"
  exit 0
fi

info "Starting MCP server + Cloudflare tunnel (scripts/dev.sh)..."
# Export the final workspace for dev.sh (matches .env); pass the user's token
# environment through untouched. dev.sh reads the freshly written .env itself.
exec env WORKSPACE_ROOT="$FINAL_WORKSPACE" bash "${SCRIPT_DIR}/dev.sh"
