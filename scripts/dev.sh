#!/usr/bin/env bash
#
# scripts/dev.sh - run the local Gemini MCP server together with its Cloudflare tunnel.
#
# Usage:
#   scripts/dev.sh [--insecure-local-dev]
#
#   1. Loads .env from the project root and validates the required settings.
#   2. In normal mode: ensures the named Cloudflare tunnel exists (npx wrangler
#      tunnel list/create), starts `uv run local-gemini-mcp`, waits for
#      http://127.0.0.1:$LOCAL_PORT/healthz, then starts
#      `npx wrangler tunnel run <TUNNEL_NAME>`.
#   3. In --insecure-local-dev mode: runs ONLY the local server on 127.0.0.1
#      with Access JWT verification disabled and does NOT start the tunnel, so
#      the unauthenticated listener is never exposed publicly.
#   4. Supervises children: Ctrl-C, SIGTERM, or either child exiting tears
#      down the remaining children/process groups cleanly (no orphaned
#      npx/node/cloudflared/uv/python).
#
# Requirements:
#   - uv (or UV_BIN=/abs/path/to/uv), curl, Node.js (npx), bash.
#   - Current Wrangler `tunnel` commands require API-token authentication
#     (OAuth `wrangler login` tokens do not include Cloudflare Tunnel scopes yet):
#     set CLOUDFLARE_API_TOKEN (Account -> Cloudflare Tunnel -> Edit) and let
#     scripts/setup_cloudflare.py write CLOUDFLARE_ACCOUNT_ID into .env. The token
#     is passed ONLY to the Wrangler tunnel subprocesses, never to the MCP server.
#   - `npx wrangler login` is still useful for other Wrangler commands and is
#     attempted automatically if no API token is present (future-proofing).
#   - Wrangler may prompt to download cloudflared on first tunnel use. Since this
#     script runs the tunnel non-interactively (stdin from /dev/null), run
#     `npx wrangler tunnel run <TUNNEL_NAME>` once interactively first, or install
#     cloudflared yourself / set CLOUDFLARED_PATH.
#   - Normal mode requires CF_ACCESS_AUD and CF_TEAM_DOMAIN in .env (written by
#     scripts/setup_cloudflare.py). Use --insecure-local-dev for local-only testing
#     (no tunnel is started).
#
# Optional environment overrides:
#   UV_BIN                uv executable to run (default: uv). The launchd template
#                         sets this to the absolute path of uv.
#   CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID
#                         Read from the environment or .env; forwarded only to
#                         Wrangler tunnel commands, stripped from the MCP server.
#   INSECURE_LOCAL_DEV=1  Same effect as passing --insecure-local-dev.
#
# Compatible with macOS /bin/bash 3.2 (no bash 4+ features).

set -Eeuo pipefail

SCRIPT_NAME="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
ENV_FILE="${PROJECT_ROOT}/.env"

# Bounded retries / grace periods.
HEALTH_MAX_ATTEMPTS=90        # 90 * 0.5s = 45s for the server to become healthy
HEALTH_INTERVAL_SECS=0.5
SHUTDOWN_GRACE_TICKS=50       # 50 * 0.1s = 5s per process group before SIGKILL
SHUTDOWN_GRACE_SLEEP=0.1
TUNNEL_START_GRACE_SECS=1     # catch immediate Wrangler failures before the banner

# Runtime state shared with the EXIT trap (populated as the script progresses).
CLEANED_UP=0
MCP_PID=""
TUNNEL_PID=""
MCP_PREFIX_PID=""
TUNNEL_PREFIX_PID=""
TMP_DIR=""
MCP_FIFO=""
TUNNEL_FIFO=""
MCP_CMD=()
INSECURE=0
UV_BIN="${UV_BIN:-uv}"

SPACE_RE='[[:space:]]'

# ---------------------------------------------------------------------------
# Logging / usage
# ---------------------------------------------------------------------------
info() { printf '[dev] %s\n' "$*" >&2; }
warn() { printf '[dev] WARN: %s\n' "$*" >&2; }
err()  { printf '[dev] ERROR: %s\n' "$*" >&2; }

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} [--insecure-local-dev]

Runs the local Gemini MCP server together with its Cloudflare tunnel.

Options:
  --insecure-local-dev  Pass --insecure-local-dev to the MCP server, skip the
                        CF_ACCESS_AUD / CF_TEAM_DOMAIN checks, and DO NOT start
                        the Cloudflare tunnel. Cloudflare Access JWT
                        verification is DISABLED: local testing only.
  -h, --help            Show this help and exit.

Settings are read from ${ENV_FILE} or the process environment:
  Required:                      DOMAIN, TUNNEL_NAME, LOCAL_PORT
  Required (normal mode):        CF_ACCESS_AUD, CF_TEAM_DOMAIN
  Wrangler auth (normal mode):   CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID
                                 (current Wrangler tunnel commands need API-token
                                 auth; setup_cloudflare.py writes the account ID)
  Shown in the banner:           ALLOWED_EMAIL
EOF
}

# ---------------------------------------------------------------------------
# Process-group teardown (idempotent; safe to call from EXIT trap)
# ---------------------------------------------------------------------------
group_alive() {
  [[ -n "${1:-}" ]] && kill -0 -- "-$1" 2>/dev/null
}

signal_target() {
  local pgid="$1" sig="$2"
  # Each child is started under `set -m`, so it is its own process-group leader
  # (PGID == PID). A negative-PID signal reaches the whole tree: npx -> node ->
  # wrangler -> cloudflared, or uv -> python.
  if ! kill -s "$sig" -- "-$pgid" 2>/dev/null; then
    # Fallback in case job control did not create a separate process group.
    kill -s "$sig" "$pgid" 2>/dev/null || true
  fi
}

stop_group() {
  local pgid="$1" label="$2" ticks=0

  [[ -n "$pgid" ]] || return 0

  # Keep checking the group even if its leader already exited, so descendants
  # left behind in the same process group are still cleaned up.
  if group_alive "$pgid" || kill -0 "$pgid" 2>/dev/null; then
    info "Stopping ${label} (process group ${pgid})..."
    signal_target "$pgid" TERM
    while { group_alive "$pgid" || kill -0 "$pgid" 2>/dev/null; } && (( ticks < SHUTDOWN_GRACE_TICKS )); do
      sleep "$SHUTDOWN_GRACE_SLEEP"
      ticks=$((ticks + 1))
    done
    if group_alive "$pgid" || kill -0 "$pgid" 2>/dev/null; then
      warn "${label} did not stop within the grace period; sending SIGKILL."
      signal_target "$pgid" KILL
      sleep 0.2
    fi
  fi

  # Reap our direct child (returns immediately if bash already has its status).
  wait "$pgid" 2>/dev/null || true
  return 0
}

stop_prefixer() {
  local pid="$1" ticks=0

  [[ -n "$pid" ]] || return 0

  # Prefixers exit on FIFO EOF once the writers above are gone; give them a
  # moment, then force them if they are still blocked (e.g. failed startup).
  while kill -0 "$pid" 2>/dev/null && (( ticks < 10 )); do
    sleep 0.1
    ticks=$((ticks + 1))
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill -s TERM "$pid" 2>/dev/null || true
    sleep 0.1
    if kill -0 "$pid" 2>/dev/null; then
      kill -s KILL "$pid" 2>/dev/null || true
    fi
  fi
  wait "$pid" 2>/dev/null || true
  return 0
}

cleanup() {
  if [[ "$CLEANED_UP" == "1" ]]; then
    return 0
  fi
  CLEANED_UP=1

  # Ignore further signals so a second Ctrl-C cannot leave teardown half-done.
  trap '' INT TERM HUP
  trap - EXIT

  # Stop the tunnel first, then the server it forwards to.
  stop_group "$TUNNEL_PID" "Cloudflare tunnel runner"
  TUNNEL_PID=""
  stop_group "$MCP_PID" "MCP server"
  MCP_PID=""

  stop_prefixer "$TUNNEL_PREFIX_PID"
  TUNNEL_PREFIX_PID=""
  stop_prefixer "$MCP_PREFIX_PID"
  MCP_PREFIX_PID=""

  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
  TMP_DIR=""
  return 0
}

on_exit() {
  local rc=$?
  trap - EXIT
  trap - INT
  trap - TERM
  trap - HUP
  set +e
  cleanup
  exit "$rc"
}

on_signal() {
  # Exiting runs the EXIT trap (cleanup) and preserves a signal-style exit code.
  # $1 is the signal name (documentation only); $2 is the exit code to use.
  exit "$2"
}

trap on_exit EXIT
trap 'on_signal INT 130' INT
trap 'on_signal TERM 143' TERM
trap 'on_signal HUP 129' HUP

# ---------------------------------------------------------------------------
# Wrangler helpers
# ---------------------------------------------------------------------------
# Wrangler tunnel commands currently authenticate with an API token rather than
# OAuth login. Pass credentials only to the Wrangler subprocess so the MCP server
# (and commands it runs) never inherit CLOUDFLARE_API_TOKEN.
run_wrangler() {
  if [[ -n "${WRANGLER_TOKEN:-}" && -n "${WRANGLER_ACCOUNT_ID:-}" ]]; then
    CLOUDFLARE_API_TOKEN="$WRANGLER_TOKEN" CLOUDFLARE_ACCOUNT_ID="$WRANGLER_ACCOUNT_ID" \
      npx --yes wrangler "$@"
  elif [[ -n "${WRANGLER_TOKEN:-}" ]]; then
    CLOUDFLARE_API_TOKEN="$WRANGLER_TOKEN" npx --yes wrangler "$@"
  elif [[ -n "${WRANGLER_ACCOUNT_ID:-}" ]]; then
    CLOUDFLARE_ACCOUNT_ID="$WRANGLER_ACCOUNT_ID" npx --yes wrangler "$@"
  else
    npx --yes wrangler "$@"
  fi
}

auth_error_hint() {
  cat >&2 <<'EOF'
[dev] Wrangler could not authenticate for tunnel commands.
[dev] Current Wrangler tunnel commands require API-token authentication (an OAuth
[dev] `npx wrangler login` session does not include Cloudflare Tunnel scopes yet):
[dev]   1. Create/keep a scoped token with Account -> Cloudflare Tunnel -> Edit.
[dev]   2. Export it or put it in .env:
[dev]        CLOUDFLARE_API_TOKEN=...
[dev]   3. Ensure CLOUDFLARE_ACCOUNT_ID is in .env; `uv run python scripts/setup_cloudflare.py`
[dev]      discovers the account and writes it automatically.
[dev]   4. Retry: bash scripts/dev.sh
[dev] dev.sh forwards the token ONLY to Wrangler, never to the MCP server.
[dev] (`npx wrangler login` is still used automatically when no token is present and
[dev] remains useful for other Wrangler commands.)
EOF
}

output_looks_like_auth_error() {
  printf '%s' "$1" | grep -Eiq 'not logged in|not authenticated|wrangler login|login required|authentication error|unauthorized|code.{0,3}10000|invalid api token|oauth'
}

# Return 0 if TUNNEL_NAME appears as an exact tunnel name in `wrangler tunnel list`.
# Handles both the default table and JSON-ish output without substring matches
# (e.g. my-app must not match my-app-2 or my-app-test).
output_lists_tunnel() {
  local output="$1" want="$2" compact=""

  # JSON: remove whitespace and look for the exact `"name":"<want>"` pair. The
  # closing quote prevents prefix false positives.
  compact="$(printf '%s' "$output" | tr -d '[:space:]')"
  if printf '%s' "$compact" | grep -Fq "\"name\":\"${want}\""; then
    return 0
  fi

  # Table output. Wrangler versions differ:
  #   old:  ID                                   Name       Status    Created
  #   new:  ┌──────────────┬──────────────────┬──────────┬────────────┬────────────┐
  #         │ id           │ name             │ status   │ created_at │ tun_type   │
  #         │ f70ff985-... │ my-app           │ inactive │ ...        │ cfd_tunnel │
  # Strip ANSI escapes, tokenize on any non [A-Za-z0-9._-] separator (box
  # drawing, pipes, whitespace, colons), and look for an exact token match
  # immediately following a UUID token. This is independent of column headers
  # and table styling.
  printf '%s\n' "$output" | awk -v want="$want" '
    {
      line = $0
      gsub(/\033\[[0-9;]*[A-Za-z]/, "", line)
      n = split(line, tok, /[^A-Za-z0-9._-]+/)
      seen_uuid = 0
      for (i = 1; i <= n; i++) {
        if (tok[i] ~ /^[0-9a-fA-F]+-[0-9a-fA-F]+-[0-9a-fA-F]+-[0-9a-fA-F]+-[0-9a-fA-F]+$/) {
          seen_uuid = 1
        } else if (seen_uuid && tok[i] == want) {
          found = 1
        }
      }
    }
    END { exit(found ? 0 : 1) }
  '
}

output_says_tunnel_exists() {
  printf '%s' "$1" | grep -Eiq 'already have a tunnel with this name|code.{0,4}1013|409[[:space:]]*\{'
}

ensure_tunnel() {
  local list_output="" list_rc=0 create_output="" create_rc=0

  info "Checking Cloudflare tunnels (wrangler tunnel list; first run may download Wrangler)..."
  if list_output="$(run_wrangler tunnel list </dev/null 2>&1)"; then
    list_rc=0
  else
    list_rc=$?
  fi

  if (( list_rc != 0 )); then
    printf '%s\n' "$list_output" >&2
    if output_looks_like_auth_error "$list_output"; then
      auth_error_hint
    fi
    err "'npx wrangler tunnel list' failed (exit ${list_rc}). Check your network connection and Cloudflare account, then retry."
    exit 1
  fi

  if output_lists_tunnel "$list_output" "$TUNNEL_NAME"; then
    info "Tunnel '${TUNNEL_NAME}' already exists."
    return 0
  fi

  info "Tunnel '${TUNNEL_NAME}' not found; creating it (wrangler tunnel create ${TUNNEL_NAME})..."
  if create_output="$(run_wrangler tunnel create "$TUNNEL_NAME" </dev/null 2>&1)"; then
    create_rc=0
  else
    create_rc=$?
  fi
  printf '%s\n' "$create_output"

  if (( create_rc != 0 )); then
    if output_says_tunnel_exists "$create_output"; then
      # The API may reject create with 409 even when a just-created tunnel has
      # not appeared in `tunnel list` yet (or a concurrent run created it).
      info "Tunnel '${TUNNEL_NAME}' already exists in Cloudflare; continuing."
      return 0
    fi
    if output_looks_like_auth_error "$create_output"; then
      auth_error_hint
    fi
    err "'npx wrangler tunnel create ${TUNNEL_NAME}' failed (exit ${create_rc})."
    exit 1
  fi

  info "Created tunnel '${TUNNEL_NAME}'."
  return 0
}

# ---------------------------------------------------------------------------
# Child process helpers
# ---------------------------------------------------------------------------
# Reads lines from a FIFO and prefixes them so interleaved logs stay readable.
start_prefixer() {
  local prefix="$1" fifo="$2" line=""
  while IFS= read -r line || [[ -n "$line" ]]; do
    printf '%s %s\n' "$prefix" "$line"
  done < "$fifo"
}

setup_streams() {
  local tmp_base="${TMPDIR:-/tmp}"
  tmp_base="${tmp_base%/}"

  TMP_DIR="$(mktemp -d "${tmp_base}/local-gemini-mcp-dev.XXXXXX")"
  MCP_FIFO="${TMP_DIR}/mcp.fifo"
  mkfifo "$MCP_FIFO"
  start_prefixer "[mcp]" "$MCP_FIFO" &
  MCP_PREFIX_PID=$!

  # No tunnel process (and no tunnel FIFO/prefixer) in insecure local-only mode.
  if [[ "$INSECURE" != "1" ]]; then
    TUNNEL_FIFO="${TMP_DIR}/tunnel.fifo"
    mkfifo "$TUNNEL_FIFO"
    start_prefixer "[tunnel]" "$TUNNEL_FIFO" &
    TUNNEL_PREFIX_PID=$!
  fi
}

start_mcp() {
  MCP_CMD=("$UV_BIN" run local-gemini-mcp)
  if [[ "$INSECURE" == "1" ]]; then
    MCP_CMD+=(--insecure-local-dev)
  fi

  info "Starting MCP server: ${MCP_CMD[*]}"
  set -m
  "${MCP_CMD[@]}" </dev/null >"$MCP_FIFO" 2>&1 &
  MCP_PID=$!
  set +m
}

wait_for_health() {
  local url="http://127.0.0.1:${LOCAL_PORT}/healthz"
  local attempts="$HEALTH_MAX_ATTEMPTS" i=0 rc=0

  info "Waiting for MCP server health at ${url} ..."
  while (( i < attempts )); do
    if ! kill -0 "$MCP_PID" 2>/dev/null; then
      set +e
      wait "$MCP_PID" 2>/dev/null
      rc=$?
      set -e
      err "MCP server exited before becoming healthy (exit ${rc}). See the [mcp] output above."
      exit 1
    fi
    if curl -fs --max-time 2 -o /dev/null "$url" 2>/dev/null; then
      info "MCP server is healthy."
      return 0
    fi
    i=$((i + 1))
    sleep "$HEALTH_INTERVAL_SECS"
  done

  err "Timed out waiting for ${url} after ${attempts} attempts. The server may still be starting or may have failed to bind 127.0.0.1:${LOCAL_PORT}."
  exit 1
}

start_tunnel() {
  local rc=0

  info "Starting Cloudflare tunnel runner: wrangler tunnel run ${TUNNEL_NAME}"
  set -m
  # stdin from /dev/null: Wrangler must never block on an interactive prompt in
  # the background (it fails fast instead, and the messages below explain how to
  # log in / fetch cloudflared interactively first). run_wrangler forwards the
  # API token and account ID to this Wrangler subprocess only.
  run_wrangler tunnel run "$TUNNEL_NAME" </dev/null >"$TUNNEL_FIFO" 2>&1 &
  TUNNEL_PID=$!
  set +m

  # Give Wrangler a brief moment to fail fast (auth, cloudflared download
  # prompt/error, etc.) before printing the "running" banner.
  sleep "$TUNNEL_START_GRACE_SECS"
  if ! kill -0 "$TUNNEL_PID" 2>/dev/null; then
    set +e
    wait "$TUNNEL_PID" 2>/dev/null
    rc=$?
    set -e
    err "Cloudflare tunnel runner exited immediately (exit ${rc}). See the [tunnel] output above."
    fail_hint="Hint: current Wrangler tunnel commands need CLOUDFLARE_API_TOKEN (Cloudflare Tunnel: Edit) plus CLOUDFLARE_ACCOUNT_ID (written by setup_cloudflare.py); `npx wrangler login` alone may be rejected. Test scripts/dev.sh interactively in a terminal first."
    if [[ "$INSECURE" != "1" && -z "${WRANGLER_TOKEN:-}" ]]; then
      printf '[dev] Hint: CLOUDFLARE_API_TOKEN was not set. Current Wrangler tunnel commands require an API token;\n' >&2
      printf '[dev] OAuth `wrangler login` alone may be rejected. Export the token or add it to .env, then retry.\n' >&2
    fi
    printf '[dev] %s\n' "$fail_hint" >&2
    printf '[dev] Wrangler may also ask to download cloudflared on first use (or install it / set CLOUDFLARED_PATH).\n' >&2
    exit 1
  fi
  return 0
}

print_banner() {
  local public_url="https://${DOMAIN}/mcp"
  local allowed="${ALLOWED_EMAIL:-<not set in .env>}"

  printf '\n'
  printf '========================================================================\n'
  printf ' local-gemini-mcp is running\n'
  printf '========================================================================\n'
  printf ' Local health check : http://127.0.0.1:%s/healthz\n' "$LOCAL_PORT"
  if [[ "$INSECURE" == "1" ]]; then
    printf ' Local MCP URL      : http://127.0.0.1:%s/mcp\n' "$LOCAL_PORT"
    printf '\n'
    printf ' ACCESS: INSECURE LOCAL DEV MODE - Access JWT verification is DISABLED.\n'
    printf ' The Cloudflare tunnel was NOT started. This listener is only reachable\n'
    printf ' on 127.0.0.1; point a local MCP client at the local URL above.\n'
    printf ' Never expose this mode through a tunnel, proxy, or port forward.\n'
  else
    printf ' Public MCP URL     : %s\n' "$public_url"
    printf '\n'
    printf ' Gemini Custom Apps:\n'
    printf '   Server URL                 : %s\n' "$public_url"
    printf '   Client ID / Client Secret  : leave BLANK (Cloudflare Access handles OAuth)\n'
    printf '\n'
    printf ' Cloudflare Access manages OAuth in front of %s.\n' "$public_url"
    printf ' Only ALLOWED_EMAIL=%s can authenticate.\n' "$allowed"
  fi
  printf '\n'
  printf ' Logs are prefixed with [mcp]%s. Press Ctrl-C to stop everything.\n' \
    "$([[ "$INSECURE" == "1" ]] && printf '' || printf ' and [tunnel]')"
  printf '========================================================================\n'
  printf '\n'
}

supervise() {
  local rc=0

  while :; do
    if ! kill -0 "$MCP_PID" 2>/dev/null; then
      set +e
      wait "$MCP_PID" 2>/dev/null
      rc=$?
      set -e
      (( rc == 0 )) && rc=1
      err "MCP server exited unexpectedly (exit ${rc})."
      exit "$rc"
    fi
    if [[ -n "$TUNNEL_PID" ]] && ! kill -0 "$TUNNEL_PID" 2>/dev/null; then
      set +e
      wait "$TUNNEL_PID" 2>/dev/null
      rc=$?
      set -e
      (( rc == 0 )) && rc=1
      err "Cloudflare tunnel runner exited unexpectedly (exit ${rc}). Stopping the MCP server."
      printf '[dev] Hint: if Wrangler asked to log in or download cloudflared, run scripts/dev.sh manually once.\n' >&2
      exit "$rc"
    fi
    sleep 0.5
  done
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
INSECURE_FLAG=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --insecure-local-dev)
      INSECURE_FLAG=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      err "Unknown argument: $1"
      exit 2
      ;;
  esac
  shift
done

cd -- "$PROJECT_ROOT"

# ---------------------------------------------------------------------------
# Load and validate .env
# ---------------------------------------------------------------------------
if [[ ! -f "$ENV_FILE" ]]; then
  err "No .env file found at ${ENV_FILE}."
  cat >&2 <<'EOF'
[dev] Create .env from the example first:
[dev]     cp .env.example .env
[dev] Then let the Cloudflare setup script create the Access application, tunnel config
[dev] and write CF_TEAM_DOMAIN / CF_ACCESS_AUD into .env (see scripts/setup_cloudflare.py):
[dev]     uv run python scripts/setup_cloudflare.py
[dev] For local-only testing without Cloudflare Access, quote any placeholder values in
[dev] .env and run: scripts/dev.sh --insecure-local-dev
EOF
  exit 1
fi

# .env is shell-sourced, so catch the one dangerous placeholder pattern up front:
# an unquoted CF_TEAM_DOMAIN=https://<your-team>.cloudflareaccess.com would be parsed
# as I/O redirection and fail with a confusing "No such file or directory" error.
UNQUOTED_ANGLE_RE="^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=[^\"'#]*[<>]"
if grep -Eq "$UNQUOTED_ANGLE_RE" "$ENV_FILE"; then
  bad_lines="$(grep -En "$UNQUOTED_ANGLE_RE" "$ENV_FILE" | cut -d: -f1 | tr '\n' ' ')"
  err ".env has an unquoted '<' or '>' on line(s): ${bad_lines% } (likely the CF_TEAM_DOMAIN placeholder)."
  cat >&2 <<'EOF'
[dev] That line cannot be safely loaded by bash, so scripts/dev.sh stopped before sourcing .env.
[dev] Fix it in one of two ways:
[dev]   1. Run the Cloudflare setup script to write your real team domain and Access AUD:
[dev]        uv run python scripts/setup_cloudflare.py
[dev]   2. Or quote the placeholder value in .env, for example:
[dev]        CF_TEAM_DOMAIN='https://<your-team>.cloudflareaccess.com'
[dev]      then run: scripts/dev.sh --insecure-local-dev
EOF
  exit 1
fi

# Snapshot already-set environment values for config keys so the process
# environment takes precedence over .env (matching the Python config loader).
# Without this, an exported CLOUDFLARE_API_TOKEN would be overwritten by the
# blank CLOUDFLARE_API_TOKEN= line copied from .env.example.
ENV_OVERRIDE_KEYS=(
  DOMAIN ROOT_ZONE ALLOWED_EMAIL CF_TEAM_DOMAIN CF_ACCESS_AUD
  CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID CLOUDFLARE_ZONE_ID
  TUNNEL_NAME LOCAL_PORT WORKSPACE_ROOT READ_ONLY_DEFAULT READ_ONLY
  DENY_GLOBS ALLOWED_CMD_PREFIXES MAX_OUTPUT_CHARS AUDIT_LOG_PATH LOG_LEVEL
  UV_BIN INSECURE_LOCAL_DEV CLOUDFLARED_PATH
)
ENV_OVERRIDE_NAMES=()
ENV_OVERRIDE_VALUES=()
for _key in "${ENV_OVERRIDE_KEYS[@]}"; do
  if [[ -n "${!_key+x}" ]]; then
    ENV_OVERRIDE_NAMES+=("$_key")
    ENV_OVERRIDE_VALUES+=("${!_key}")
  fi
done
unset _key

info "Loading ${ENV_FILE} (exported environment variables take precedence)"
set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

for _idx in "${!ENV_OVERRIDE_NAMES[@]}"; do
  printf -v "${ENV_OVERRIDE_NAMES[$_idx]}" '%s' "${ENV_OVERRIDE_VALUES[$_idx]}"
done
unset _idx ENV_OVERRIDE_KEYS ENV_OVERRIDE_NAMES ENV_OVERRIDE_VALUES

# Deployment/control-plane credentials must never reach the MCP server process
# (nor commands it spawns). Wrangler tunnel commands need API-token auth, so keep
# the token in NON-exported shell variables and forward it only inside
# run_wrangler() for the tunnel subprocesses.
unset WRANGLER_TOKEN WRANGLER_ACCOUNT_ID 2>/dev/null || true
WRANGLER_TOKEN="${CLOUDFLARE_API_TOKEN:-}"
WRANGLER_ACCOUNT_ID="${CLOUDFLARE_ACCOUNT_ID:-}"
unset CLOUDFLARE_API_TOKEN CLOUDFLARE_API_KEY CLOUDFLARE_EMAIL \
  CLOUDFLARE_API_USER_SERVICE_KEY CF_API_TOKEN CLOUDFLARE_ACCOUNT_ID \
  CF_ACCESS_CLIENT_ID CF_ACCESS_CLIENT_SECRET 2>/dev/null || true

# UV_BIN may come from the environment (launchd plist) or .env; default to `uv`.
UV_BIN="${UV_BIN:-uv}"

# Insecure mode: --insecure-local-dev flag or INSECURE_LOCAL_DEV=1 (env or .env).
case "${INSECURE_LOCAL_DEV:-0}" in
  1|true|TRUE|yes|YES|on|ON) INSECURE=1 ;;
  0|""|false|FALSE|no|NO|off|OFF) INSECURE=0 ;;
  *) warn "Unrecognized INSECURE_LOCAL_DEV='${INSECURE_LOCAL_DEV}'; treating it as disabled." ;;
esac
if [[ "$INSECURE_FLAG" == "1" ]]; then
  INSECURE=1
fi

check_required() {
  local name="$1" hint="$2" value="${!1:-}"
  if [[ -z "$value" ]]; then
    err "${name} is missing or empty in ${ENV_FILE}."
    printf '[dev] %s\n' "$hint" >&2
    exit 1
  fi
}

check_required DOMAIN "Set DOMAIN to the public hostname only, e.g. DOMAIN=mcp.meizuflux.com"
check_required TUNNEL_NAME "Set TUNNEL_NAME to the Cloudflare Tunnel name, e.g. TUNNEL_NAME=local-gemini-mcp"
check_required LOCAL_PORT "Set LOCAL_PORT to the local listener port, e.g. LOCAL_PORT=9000"

DOMAIN_RE='^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'
if [[ ! "$DOMAIN" =~ $DOMAIN_RE ]]; then
  err "DOMAIN='${DOMAIN}' is not a bare hostname."
  printf '[dev] Use only the hostname (no https://, path, or placeholder), e.g. DOMAIN=mcp.meizuflux.com\n' >&2
  exit 1
fi

TUNNEL_NAME_RE='^[A-Za-z0-9][A-Za-z0-9._-]*$'
if [[ ! "$TUNNEL_NAME" =~ $TUNNEL_NAME_RE ]]; then
  err "TUNNEL_NAME='${TUNNEL_NAME}' contains unsupported characters."
  printf '[dev] Use letters, digits, ".", "_" or "-", starting with a letter or digit (no spaces or leading dash).\n' >&2
  exit 1
fi

PORT_RE='^[0-9]+$'
if [[ ! "$LOCAL_PORT" =~ $PORT_RE ]] || (( ${#LOCAL_PORT} > 5 )) || (( 10#$LOCAL_PORT < 1 || 10#$LOCAL_PORT > 65535 )); then
  err "LOCAL_PORT='${LOCAL_PORT}' is not a valid TCP port (1-65535)."
  exit 1
fi
LOCAL_PORT=$((10#$LOCAL_PORT))

if [[ "$INSECURE" == "1" ]]; then
  cat >&2 <<'EOF'

[dev] **********************************************************************
[dev] * WARNING: INSECURE LOCAL DEV MODE                                   *
[dev] * Cloudflare Access JWT verification is DISABLED on the MCP server.  *
[dev] * The Cloudflare tunnel will NOT be started; 127.0.0.1 only.         *
[dev] * Use only for local smoke tests. Never expose this mode publicly.   *
[dev] **********************************************************************

EOF
else
  if [[ -z "${CF_ACCESS_AUD:-}" ]]; then
    err "CF_ACCESS_AUD is missing or empty in ${ENV_FILE}."
    cat >&2 <<'EOF'
[dev] Normal mode needs your Cloudflare Access application audience (AUD) tag so the
[dev] MCP server can verify Access JWTs. Run the Cloudflare setup script to create the
[dev] Access application and write CF_TEAM_DOMAIN / CF_ACCESS_AUD into .env:
[dev]     uv run python scripts/setup_cloudflare.py
[dev] For local-only testing without Access verification, run:
[dev]     scripts/dev.sh --insecure-local-dev
EOF
    exit 1
  fi
  if [[ "$CF_ACCESS_AUD" == *"<"* || "$CF_ACCESS_AUD" == *">"* || "$CF_ACCESS_AUD" =~ $SPACE_RE ]]; then
    err "CF_ACCESS_AUD='${CF_ACCESS_AUD}' is still a placeholder or contains whitespace."
    printf '[dev] Run scripts/setup_cloudflare.py to populate it, or use scripts/dev.sh --insecure-local-dev for local-only testing.\n' >&2
    exit 1
  fi

  if [[ -z "${CF_TEAM_DOMAIN:-}" ]]; then
    err "CF_TEAM_DOMAIN is missing or empty in ${ENV_FILE}."
    cat >&2 <<'EOF'
[dev] Normal mode needs your Zero Trust team domain, e.g. https://myteam.cloudflareaccess.com.
[dev] Run the Cloudflare setup script to discover it and write CF_TEAM_DOMAIN / CF_ACCESS_AUD into .env:
[dev]     uv run python scripts/setup_cloudflare.py
[dev] For local-only testing without Access verification, run:
[dev]     scripts/dev.sh --insecure-local-dev
EOF
    exit 1
  fi
  if [[ "$CF_TEAM_DOMAIN" == *"<"* || "$CF_TEAM_DOMAIN" == *">"* || "$CF_TEAM_DOMAIN" == *"your-team"* ]]; then
    err "CF_TEAM_DOMAIN in ${ENV_FILE} is still the placeholder: ${CF_TEAM_DOMAIN}"
    cat >&2 <<'EOF'
[dev] Run the Cloudflare setup script to discover your Zero Trust team domain and fill in .env:
[dev]     uv run python scripts/setup_cloudflare.py
[dev] Or set it manually, e.g. CF_TEAM_DOMAIN=https://myteam.cloudflareaccess.com (no trailing slash).
[dev] For local-only testing without Access verification, run:
[dev]     scripts/dev.sh --insecure-local-dev
EOF
    exit 1
  fi
  if [[ "$CF_TEAM_DOMAIN" != https://* || "$CF_TEAM_DOMAIN" == */ || "$CF_TEAM_DOMAIN" =~ $SPACE_RE ]]; then
    err "CF_TEAM_DOMAIN='${CF_TEAM_DOMAIN}' must be an https:// URL with no trailing slash or whitespace (e.g. https://myteam.cloudflareaccess.com)."
    exit 1
  fi

  # Current Wrangler tunnel commands need API-token auth. Do not hard-fail so a
  # future Wrangler that accepts `wrangler login` OAuth scopes still works; point
  # out the missing values early and let ensure_tunnel() print the exact error.
  if [[ -z "$WRANGLER_TOKEN" ]]; then
    warn "CLOUDFLARE_API_TOKEN is not set. Current Wrangler tunnel commands require API-token auth (Account -> Cloudflare Tunnel -> Edit); if 'wrangler tunnel' rejects OAuth login, set it in .env or export it."
  fi
  if [[ -z "$WRANGLER_ACCOUNT_ID" ]]; then
    warn "CLOUDFLARE_ACCOUNT_ID is not set. Run 'uv run python scripts/setup_cloudflare.py' to write the discovered account ID into .env (Wrangler needs it alongside the token)."
  fi
fi

# ---------------------------------------------------------------------------
# Required tools
# ---------------------------------------------------------------------------
if ! command -v "$UV_BIN" >/dev/null 2>&1; then
  if [[ "$UV_BIN" == "uv" ]]; then
    err "'uv' was not found on PATH."
    printf '[dev] Install uv (https://docs.astral.sh/uv/, e.g. brew install uv) or set UV_BIN=/absolute/path/to/uv.\n' >&2
  else
    err "UV_BIN='${UV_BIN}' was not found or is not executable."
    printf '[dev] Set UV_BIN to the absolute path of uv (run: command -v uv), or unset it to use uv from PATH.\n' >&2
  fi
  printf '[dev] Under launchd, make sure the plist PATH includes the directory containing uv.\n' >&2
  printf '[dev] Current PATH: %s\n' "$PATH" >&2
  exit 127
fi

if ! command -v npx >/dev/null 2>&1; then
  err "'npx' was not found on PATH. It ships with Node.js and is required for the Cloudflare tunnel (Wrangler)."
  cat >&2 <<'EOF'
[dev] Install Node.js, for example: brew install node
[dev] Make sure the directory containing npx is on PATH. If you run this under launchd,
[dev] add that directory to the plist PATH (/opt/homebrew/bin and /usr/local/bin are the usual spots).
EOF
  printf '[dev] Current PATH: %s\n' "$PATH" >&2
  exit 127
fi

if ! command -v curl >/dev/null 2>&1; then
  err "'curl' was not found on PATH (needed for the local health check)."
  printf '[dev] Current PATH: %s\n' "$PATH" >&2
  exit 127
fi

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------
if [[ "$INSECURE" == "1" ]]; then
  info "Insecure local-only mode: skipping tunnel creation/runner (127.0.0.1:${LOCAL_PORT} only)."
else
  ensure_tunnel
fi
setup_streams
start_mcp
wait_for_health
if [[ "$INSECURE" != "1" ]]; then
  start_tunnel
fi
print_banner
supervise
