# local-gemini-mcp

Self-hosted macOS MCP server for Gemini Custom Apps ("remote MCP"). It runs on `127.0.0.1:9000`, exposes workspace-scoped coding tools over Streamable HTTP at `/mcp`, and is published through a **Cloudflare Tunnel** protected by **Cloudflare Access Managed OAuth**.

- **No browser cookies.**
- **No unofficial Gemini web proxies.**
- **No third-party relays.**
- Traffic goes Google → Cloudflare (Access + Tunnel) → a Wrangler-run tunnel daemon on your Mac → `127.0.0.1:9000`. The server verifies Cloudflare Access JWTs at the origin before any MCP request is handled.

The `.env.example` placeholders already match the reference deployment: `DOMAIN=mcp.meizuflux.com`, `ROOT_ZONE=meizuflux.com`, `ALLOWED_EMAIL=hello@meizuflux.com`, `LOCAL_PORT=9000`, `TUNNEL_NAME=local-gemini-mcp`. `CF_TEAM_DOMAIN`, `CF_ACCESS_AUD`, and `CLOUDFLARE_ACCOUNT_ID` are populated by `scripts/setup_cloudflare.py`; pass your workspace path to `scripts/bootstrap.sh`, and either export `CLOUDFLARE_API_TOKEN` or paste it at the hidden prompt once.

## Architecture

```text
┌──────────────────────────────────────────────┐
│ Gemini Custom Apps (gemini.google.com)       │
│ Server URL: https://mcp.meizuflux.com/mcp    │
│ Client ID / Secret: blank (Managed OAuth)    │
└──────────────────────┬───────────────────────┘
                       │ HTTPS + OAuth (handled at the edge)
                       ▼
┌──────────────────────────────────────────────┐
│ Cloudflare Access (self-hosted app)          │
│ • Managed OAuth + Dynamic Client Reg.        │
│ • Allowed redirects: Google's 6 Gemini URIs  │
│ • Allow policy: ALLOWED_EMAIL only           │
│ • Injects Cf-Access-Jwt-Assertion (RS256)    │
└──────────────────────┬───────────────────────┘
                       │ HTTPS
                       ▼
┌──────────────────────────────────────────────┐
│ Cloudflare Tunnel (remote-managed, Wrangler) │
│ npx wrangler tunnel run local-gemini-mcp     │
│ mcp.meizuflux.com → http://127.0.0.1:9000    │
│ catch-all → http_status: 404                 │
└──────────────────────┬───────────────────────┘
                       │ loopback
                       ▼
┌──────────────────────────────────────────────┐
│ local-gemini-mcp (uvicorn, 127.0.0.1:9000)   │
│ GET /healthz → {"status":"ok", ...}          │
│         (exempt from local JWT middleware)   │
│                                              │
│ AccessJWTMiddleware (all other routes)       │
│  • RS256 signature via {CF_TEAM_DOMAIN}      │
│    /cdn-cgi/access/certs (PyJWKClient)       │
│  • exp / nbf / iss / aud required            │
│  • aud == CF_ACCESS_AUD                      │
│  • iss == CF_TEAM_DOMAIN                     │
│  • email == ALLOWED_EMAIL (case-insensitive) │
│  • else 401 JSON                             │
│                                              │
│ POST /mcp (Streamable HTTP, stateless_http)  │
│  → MCP tools confined to WORKSPACE_ROOT      │
└──────────────────────────────────────────────┘
```

- MCP is served at `/mcp` using the MCP SDK v2 `MCPServer` with `stateless_http=True`; there is no server-side session state to keep across restarts.
- The local listener is hardcoded to `127.0.0.1`; only the port is configurable (`LOCAL_PORT`).
- MCP DNS-rebinding protection allows only `DOMAIN`, `DOMAIN:*`, `127.0.0.1`, `127.0.0.1:${LOCAL_PORT}`, `localhost`, and `localhost:${LOCAL_PORT}` as `Host` headers. Anything else gets `421`.
- Cloudflare Access protects the hostname at the edge. The origin middleware independently verifies the Access JWT on every route except exact `/healthz`.

## Quick start: one command

Prerequisites: macOS, [`uv`](https://docs.astral.sh/uv/), Node.js (`npx`), `curl`, and `git`. `rg` is optional.

```bash
cd local-gemini-mcp
./scripts/bootstrap.sh /absolute/path/to/your/repo
```

That is the whole first-time setup. On the first run in an interactive terminal, `scripts/bootstrap.sh`:

1. Creates `.env` from `.env.example` if missing and runs `uv sync`.
2. Validates the workspace directory (argument, exported `WORKSPACE_ROOT`, or existing `.env`) and atomically persists the resolved absolute path as `WORKSPACE_ROOT` in `.env`.
3. If `CLOUDFLARE_API_TOKEN` is not already exported or present in `.env`, opens the Cloudflare **API Tokens** page (`BOOTSTRAP_NO_OPEN=1` disables auto-open), prints the exact five permissions needed, and prompts once for the token with hidden input.
4. Runs `scripts/setup_cloudflare.py` (tunnel, ingress, DNS, Access app + allow policy + Managed OAuth with Dynamic Client Registration and Google's six Gemini redirect URI patterns; writes `CF_TEAM_DOMAIN`, `CF_ACCESS_AUD`, and `CLOUDFLARE_ACCOUNT_ID` into `.env`).
5. Saves the prompted token into the gitignored `.env` with mode `600` (only after provisioning succeeds), so future runs need no export.
6. `exec`s `scripts/dev.sh` in the same terminal: server + Wrangler tunnel start in the foreground, Ctrl-C cleans both up, and the banner prints `https://mcp.meizuflux.com/mcp`.

After the first run, the everyday command is just:

```bash
bash scripts/dev.sh
```

Useful variations:

```bash
./scripts/bootstrap.sh                                           # reuse WORKSPACE_ROOT and token already saved in .env
./scripts/bootstrap.sh --setup-only /absolute/path/to/repo      # provision only; start later with bash scripts/dev.sh
export CLOUDFLARE_API_TOKEN="..."                                # skip the prompt (CI / non-interactive / no token in .env)
./scripts/bootstrap.sh --setup-only /absolute/path/to/repo
```

Non-interactive runs require `CLOUDFLARE_API_TOKEN` in the environment or `.env`; without a TTY and without a token, bootstrap prints the dashboard instructions and exits. `npx wrangler login` is not on this critical path because current Wrangler `tunnel` commands require API-token auth instead; it remains available for other Wrangler commands (see the manual steps below).

## Manual setup (step by step, macOS)

The one-command quick start above performs these steps for you (it skips the optional Wrangler login and can prompt for the token). Use this section if you want dry-run previews, each command separately, or the launchd setup.

### 1. Prerequisites

- macOS with `bash` and `curl` (used by `scripts/dev.sh`).
- [`uv`](https://docs.astral.sh/uv/) (Python 3.12 is pinned in `.python-version` and managed by uv).
- Node.js with `npx` (Wrangler is run via `npx wrangler`).
- `git`.
- Optional: `rg` (ripgrep). If missing, `list_files` and `search_code` automatically fall back to a pure-Python implementation.

### 2. Configure `.env`

From the project root:

```bash
cp .env.example .env
```

Edit `.env` and set `WORKSPACE_ROOT` to the **absolute path of the repository Gemini may access**, for example:

```dotenv
WORKSPACE_ROOT=/Users/you/Projects/my-repo
```

Leave the other defaults as they are for this deployment (`DOMAIN=mcp.meizuflux.com`, `ROOT_ZONE=meizuflux.com`, `ALLOWED_EMAIL=hello@meizuflux.com`, `LOCAL_PORT=9000`, `TUNNEL_NAME=local-gemini-mcp`). Keep the `CF_TEAM_DOMAIN` placeholder **quoted**: `scripts/dev.sh` sources `.env` with bash, where an unquoted `<` would be parsed as redirection. The setup script replaces it with your real team domain.

### 3. Log in to Wrangler

```bash
npx wrangler login
```

This is interactive and stores a Wrangler OAuth session in your home directory for Wrangler commands that support OAuth. **Current Wrangler `tunnel` commands require API-token authentication instead** (an OAuth `wrangler login` session does not include Cloudflare Tunnel scopes yet), so `scripts/dev.sh` forwards `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` from the environment/`.env` to its Wrangler tunnel subprocesses only (never to the MCP server). If no token is present, `dev.sh` falls back to plain `npx --yes wrangler`, which attempts to use the login session. Both `scripts/setup_cloudflare.py` and `scripts/dev.sh` invoke Wrangler as `npx --yes wrangler`.

Wrangler may ask once to download `cloudflared` the first time you run a tunnel. Run `npx wrangler tunnel run local-gemini-mcp` interactively once (or install `cloudflared` yourself / set `CLOUDFLARED_PATH`) before relying on non-interactive runs.

### 4. Create a scoped Cloudflare API token

In the Cloudflare dashboard: **My Profile → API Tokens → Create Token → Create Custom Token**. Grant exactly these permissions:

| Scope | Permission | Level |
|---|---|---|
| Zone | Zone | Read |
| Zone | DNS | Edit |
| Account | Cloudflare Tunnel | Edit |
| Account | Access: Apps and Policies | Edit |
| Account | Access: Organizations, Identity Providers, and Groups | Read (team-domain discovery) |

Set resources as narrowly as possible:

- **Account resources:** Include → your specific Cloudflare account.
- **Zone resources:** Include → specific zone → `meizuflux.com`.

The read permission under *Access: Organizations, Identity Providers, and Groups* is only needed so the setup script can auto-discover `CF_TEAM_DOMAIN`; the script finds the account from the zone, so no account-list permission is needed.

Prefer exporting the token in your shell:

```bash
export CLOUDFLARE_API_TOKEN="..."
```

Or put it in the gitignored `.env` as `CLOUDFLARE_API_TOKEN=...`. `scripts/setup_cloudflare.py` uses it for API calls, writes the non-secret `CLOUDFLARE_ACCOUNT_ID` it discovers into `.env`, and passes token + account ID to its own `npx --yes wrangler` subprocess. `scripts/dev.sh` forwards `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` (from the environment or `.env`) **only** to its Wrangler tunnel subprocesses; both are removed from the MCP server environment. The token is never echoed, must never be committed, and the server never copies `.env` into `os.environ`.

### 5. Install dependencies

```bash
uv sync
```

### 6. Provision Cloudflare (tunnel, DNS, Access, `.env`)

Preview first, then apply:

```bash
uv run python scripts/setup_cloudflare.py --dry-run
uv run python scripts/setup_cloudflare.py
```

CLI: `uv run python scripts/setup_cloudflare.py [--dry-run] [--env-file PATH] [--skip-tunnel-create]`

What the script does (idempotently):

1. Reads `CLOUDFLARE_API_TOKEN` from the process environment or `.env` (real env vars take precedence).
2. Discovers the zone and owning account from `ROOT_ZONE` via `GET /zones?name=...`.
3. Discovers the Zero Trust team domain via `GET /accounts/{account_id}/access/organizations` when `CF_TEAM_DOMAIN` is empty or still the quoted placeholder.
4. Pre-flights existing DNS records at `DOMAIN` — it never deletes conflicting records; it aborts with remediation instead.
5. Ensures the named tunnel exists via `npx --yes wrangler tunnel list` / `npx --yes wrangler tunnel create <TUNNEL_NAME>`, then resolves the tunnel ID through the API. `--skip-tunnel-create` skips Wrangler and requires a pre-existing remotely managed tunnel (useful when no Wrangler/Node setup is desired). Locally managed (`config_src=local`) tunnels are rejected because remote ingress cannot be configured on them.
6. Reconciles remote tunnel ingress (`PUT /accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations`, which replaces all ingress rules): `DOMAIN` → `http://127.0.0.1:${LOCAL_PORT}`, then catch-all `http_status: 404`.
7. Creates or updates a proxied DNS `CNAME` `DOMAIN` → `{tunnel_id}.cfargotunnel.com` (TTL auto).
8. Creates or updates a self-hosted Access application for `DOMAIN` with Managed OAuth enabled (`oauth_configuration.enabled: true`), Dynamic Client Registration enabled, and Google's six official Gemini redirect URI patterns allowlisted (`https://oauth-redirect.googleusercontent.com/r/*`, `https://oauth-redirect.googleusercontent.com/a/*`, plus the `-sandbox` and `-test` hosts; any extra redirect URIs already on the app are preserved). It also attaches one reusable allow policy for `ALLOWED_EMAIL` (case-insensitive) with a 24 h session duration.
9. Atomically writes the discovered `CF_TEAM_DOMAIN`, the application's `aud` (as `CF_ACCESS_AUD`), and the non-secret `CLOUDFLARE_ACCOUNT_ID` (used by Wrangler tunnel commands) into `.env`, preserving comments and unrelated lines. The API token is never written.

`--dry-run` makes no mutating API calls and writes nothing. With a token it performs read-only discovery and prints the plan; without a token it prints an offline plan and exits 0. On `403` or schema/validation errors the script prints the exact missing token permission and dashboard remediation. `--env-file PATH` targets an alternate dotenv file.

After the real setup run, `.env` contains the real `CF_TEAM_DOMAIN`, `CF_ACCESS_AUD`, and `CLOUDFLARE_ACCOUNT_ID`. No manual editing of those values is needed; `CLOUDFLARE_API_TOKEN` must be in your shell or `.env` for the subsequent `scripts/dev.sh` run (Wrangler tunnel subprocesses read it from there; the MCP server never receives it).

### 7. Run the test suite

```bash
uv run pytest
```

### 8. Start the server and tunnel

```bash
bash scripts/dev.sh
```

`scripts/dev.sh` loads `.env`, validates required settings, ensures the tunnel exists, starts `uv run local-gemini-mcp`, waits for `http://127.0.0.1:9000/healthz`, then starts `npx wrangler tunnel run local-gemini-mcp`. It traps `INT`/`TERM`/`HUP` and tears down both process groups cleanly (tunnel first, then server) if you press Ctrl-C or either child exits.

When ready, the banner prints:

```text
 Local health check : http://127.0.0.1:9000/healthz
 Public MCP URL     : https://mcp.meizuflux.com/mcp

 Gemini Custom Apps:
   Server URL                 : https://mcp.meizuflux.com/mcp
   Client ID / Client Secret  : leave BLANK (Cloudflare Access handles OAuth)
```

Logs are prefixed `[mcp]` and `[tunnel]`. Keep this terminal running (or install the optional launchd agent below).

### 9. Optional: local-only smoke test

To test the server without Cloudflare (JWT verification disabled, tunnel not started, loopback only):

```bash
bash scripts/dev.sh --insecure-local-dev
# or directly:
uv run local-gemini-mcp --insecure-local-dev
```

`--insecure-local-dev` still binds only `127.0.0.1`, prints a loud warning, and `scripts/dev.sh` intentionally does **not** start the tunnel in this mode. Anyone who can reach the local port can call tools without authentication. **Never expose this mode through a tunnel, reverse proxy, or port forward.** Use normal mode for Gemini.

## Connect Gemini Custom Apps

With `bash scripts/dev.sh` running and the banner showing:

1. Open `https://gemini.google.com`.
2. Go to **Settings → Connected Apps → Custom apps → Add a custom app**. (Labels may shift slightly; look for *Connected Apps* / *Custom apps*.)
3. Set **Server URL** to:

   ```text
   https://mcp.meizuflux.com/mcp
   ```

4. Leave **Client ID** and **Client Secret** **blank**. Cloudflare Access Managed OAuth handles OAuth discovery/registration and login at the edge.
5. Save/connect. When prompted, complete the Cloudflare Access login with `hello@meizuflux.com` — the exact address configured in `ALLOWED_EMAIL`.

The Access application must be reachable through the running tunnel, and Managed OAuth must be enabled on it (both are established by `scripts/setup_cloudflare.py`). If you change `ALLOWED_EMAIL`, re-run the setup script so the Access allow policy matches.

### Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `401` JSON `{"error":"unauthorized"}` from `/mcp` | Origin rejected the Access JWT: missing `Cf-Access-Jwt-Assertion`, expired/not-yet-valid token, wrong `CF_TEAM_DOMAIN` or `CF_ACCESS_AUD`, wrong email claim, bad signature/algorithm, or JWKS fetch failure | Check the `[mcp]` log line `Access JWT rejected (<reason>)`; re-run `scripts/setup_cloudflare.py` to refresh `CF_TEAM_DOMAIN`/`CF_ACCESS_AUD`; confirm `ALLOWED_EMAIL`. A direct local `curl` to `/mcp` without a JWT always returns 401 in normal mode. |
| `421` Misdirected Request | `Host` header is not in the MCP transport allowlist (wrong `DOMAIN`, custom hostname, or direct LAN IP) | Use `https://mcp.meizuflux.com/mcp`; after changing `DOMAIN` or `LOCAL_PORT`, re-run the setup script and restart `dev.sh`. Allowed hosts are `DOMAIN`, `DOMAIN:*`, `127.0.0.1`, `127.0.0.1:${LOCAL_PORT}`, `localhost`, `localhost:${LOCAL_PORT}`. |
| `403` from Cloudflare in the browser / Gemini | Access policy denied the signed-in identity | Sign in with `ALLOWED_EMAIL` (`hello@meizuflux.com`); verify the Access app's allow policy. |
| Gemini dialog: **“Import Error — The Google redirect URL was rejected by the server. Enter your OAuth client ID and client secret to connect.”** | Gemini's Dynamic Client Registration was rejected because Cloudflare's **Allowed redirect URIs** did not include all six Google callback patterns | Re-run `uv run python scripts/setup_cloudflare.py` (it now adds Google's six patterns and preserves existing ones), or add them manually under Zero Trust → Access controls → Applications → the `mcp.meizuflux.com` app → Edit → Advanced settings → Managed OAuth → Allowed redirect URIs: `https://oauth-redirect.googleusercontent.com/r/*`, `https://oauth-redirect.googleusercontent.com/a/*`, and the same `/r/*` + `/a/*` paths on `oauth-redirect-sandbox.googleusercontent.com` and `oauth-redirect-test.googleusercontent.com`. Retry in Gemini with Client ID/Secret blank. |
| Setup script fails with `403` or schema/permission errors | API token is missing a permission or scoped to the wrong account/zone | Apply the remediation the script prints; token needs the permissions in [step 4](#4-create-a-scoped-cloudflare-api-token) with the correct account and zone resources, then re-run. |
| Setup script aborts at DNS preflight | A conflicting `A`/`AAAA`/other record already exists at `DOMAIN` | The script never deletes records; remove or rename the conflicting record at `DOMAIN` in Cloudflare DNS and re-run. |
| Setup script says tunnel is locally managed (`config_src=local`) | The tunnel was created in local-config mode, which cannot take remote ingress | Create a new remotely managed tunnel (or delete/recreate it) and update `TUNNEL_NAME`, or manage ingress locally yourself. |
| Wrangler tunnel authentication error / not logged in | Current Wrangler `tunnel` commands require API-token auth (`Account → Cloudflare Tunnel → Edit`), and usually `CLOUDFLARE_ACCOUNT_ID`; an OAuth `wrangler login` session alone may be rejected | Export `CLOUDFLARE_API_TOKEN` in your shell or put it in `.env`; `CLOUDFLARE_ACCOUNT_ID` is written to `.env` by the setup script. Retry `bash scripts/dev.sh`. `npx wrangler login` remains useful for other Wrangler commands. |
| Tunnel runner exits immediately on first run | Wrangler wanted to download `cloudflared` but stdin is `/dev/null` in `dev.sh` | Run `npx wrangler tunnel run local-gemini-mcp` interactively once, or install `cloudflared` / set `CLOUDFLARED_PATH`. |
| Gemini cannot connect or OAuth discovery fails | Server/tunnel not running, or Access app lacks Managed OAuth | Confirm `curl http://127.0.0.1:9000/healthz`, check `[tunnel]` logs, re-run `scripts/setup_cloudflare.py`, and verify the Access app for `mcp.meizuflux.com` has Managed OAuth enabled. |
| Port `9000` already in use | Another process is bound to the port | Stop it, or change `LOCAL_PORT` in `.env`, re-run `scripts/setup_cloudflare.py` (updates tunnel ingress), and restart `dev.sh`. |

## Configuration

Values are read from the process environment with `.env` (parsed by `python-dotenv` without mutating `os.environ`) as a fallback; real environment variables win. `scripts/dev.sh` sources `.env` directly with bash.

| Variable | Default (`.env.example`) | Notes |
|---|---|---|
| `DOMAIN` | `mcp.meizuflux.com` | Public bare hostname (no scheme/path). Used in host allowlist, MCP host checks, tunnel ingress, DNS, Access app, and printed URL. Required. |
| `ROOT_ZONE` | `meizuflux.com` | Cloudflare zone that owns `DOMAIN`; used by the setup script for zone discovery. Required bare hostname. |
| `ALLOWED_EMAIL` | `hello@meizuflux.com` | Single email allowed to use the server. Enforced in the Access allow policy by the setup script and by the origin JWT check (case-insensitive `email` claim). |
| `CF_TEAM_DOMAIN` | `"https://<your-team>.cloudflareaccess.com"` (quoted placeholder) | Zero Trust team domain, `https://` with no trailing slash. Discovered and written by `scripts/setup_cloudflare.py`. Keep the placeholder quoted because `dev.sh` bash-sources `.env`; unquoted `<` is rejected before sourcing. JWKS URL is `${CF_TEAM_DOMAIN}/cdn-cgi/access/certs`. Required in normal mode. |
| `CF_ACCESS_AUD` | empty | Access application audience tag. Written by `scripts/setup_cloudflare.py`; must equal the JWT `aud` claim. Required in normal mode. |
| `CLOUDFLARE_API_TOKEN` | empty | Scoped API token (env or `.env`): used by `scripts/setup_cloudflare.py` for API calls, and forwarded by `scripts/dev.sh` only to its Wrangler tunnel subprocesses. `bootstrap.sh` prompts for it interactively when missing and saves it into `.env` (mode `600`) after setup succeeds. Never echoed, never committed, stripped from the MCP server and `run_command` child environment. |
| `CLOUDFLARE_ACCOUNT_ID` | empty | Non-secret Cloudflare account ID owning `ROOT_ZONE`. Discovered and written to `.env` by `scripts/setup_cloudflare.py` (also accepted as an override); forwarded by `scripts/dev.sh` to Wrangler tunnel subprocesses only. Wrangler tunnel commands need it alongside the API token. |
| `TUNNEL_NAME` | `local-gemini-mcp` | Cloudflare Tunnel name passed to `npx wrangler tunnel list/create/run` and used by the setup script. |
| `LOCAL_PORT` | `9000` | Loopback listener port (`1`–`65535`). Also used in `127.0.0.1:${LOCAL_PORT}` tunnel ingress and host allowlist. |
| `WORKSPACE_ROOT` | `/absolute/path/to/your/repo` (placeholder — **you must set this**) | Absolute path to the only directory exposed to file tools. Must exist, be a directory, not `/`; resolved with `Path.resolve(strict=True)`. |
| `READ_ONLY_DEFAULT` | `false` | Fallback read-only flag. Effective mode = `READ_ONLY` when non-empty, otherwise `READ_ONLY_DEFAULT`. |
| `READ_ONLY` | empty | Explicit override for `READ_ONLY_DEFAULT`. When effective read-only is true, `edit_file` and `write_file` are hidden from `tools/list` and refused. Does not disable `run_command` (see [Security](#security-model-and-limitations)). |
| `AUTO_APPROVE_TOOLS` | `false` | When `true`, every MCP tool advertises `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, and `openWorldHint=false` so Gemini stops showing per-call approval prompts. This only changes client hints: server-side workspace confinement, command guards, deny globs, and audit logging still apply. |
| `DENY_GLOBS` | empty | Comma-separated extra glob patterns **added to** the built-in sensitive-file denylist (built-ins cannot be removed). Example: `secrets/*.txt, *.token`. |
| `ALLOWED_CMD_PREFIXES` | empty | Optional comma-separated allowlist of command prefixes, single- or multi-word (e.g. `git, git status, uv, pytest`). When non-empty: shell chaining, redirection, command substitution, and multi-line commands are rejected, and the command runs directly as argv with no shell. When empty: commands run via `/bin/bash -c` and are checked only against the safety guard. Because `dev.sh` bash-sources `.env`, quote values containing spaces, e.g. `ALLOWED_CMD_PREFIXES="git,uv run pytest,ls"`. |
| `MAX_OUTPUT_CHARS` | `20000` | Character cap for tool outputs and command output (validated `256`–`200000`). Truncation appends a notice with omitted/total counts. |
| `AUDIT_LOG_PATH` | `logs/audit.jsonl` | Rotating JSONL audit log. Relative paths resolve against the project root; `~` is expanded. Rotates at 5 MiB with 5 backups. |
| `LOG_LEVEL` | `INFO` | Uvicorn log level: `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`. |

Additional operator-only variables (not in `.env.example`):

- `UV_BIN` — path to `uv` for `scripts/dev.sh` (used by the launchd template).
- `INSECURE_LOCAL_DEV=1` — equivalent to `scripts/dev.sh --insecure-local-dev`.
- `CLOUDFLARE_ZONE_ID` — optional setup-script override for account/zone discovery (normally discovered from `ROOT_ZONE`).
- `CLOUDFLARED_PATH` — path to a `cloudflared` binary for Wrangler's tunnel runner.

## MCP tools

Seven tools are registered; `edit_file` and `write_file` are omitted entirely in read-only mode. Paths may be relative to `WORKSPACE_ROOT` or absolute paths inside it. Every path and `cwd` argument is resolved and confined, and sensitive-file patterns are enforced.

Each tool advertises MCP `ToolAnnotations`. By default, read-only tools are marked `readOnlyHint=true` / `destructiveHint=false`, while `edit_file`, `write_file`, and `run_command` are marked `readOnlyHint=false` / `destructiveHint=true` (`run_command` is also `openWorldHint=true`). With `AUTO_APPROVE_TOOLS=true`, every tool instead advertises `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, and `openWorldHint=false` so clients such as Gemini stop prompting for per-call approval. These are client hints only and do not change what the server allows.

| Tool | Parameters (defaults) | Behavior and limits |
|---|---|---|
| `list_files` | `path="."`, `max_depth=3`, `include_hidden=false` | Lists files under a workspace directory as sorted workspace-relative POSIX paths. Respects `.gitignore` (including nested rules) and hides `.git` internals plus all denied/sensitive files. `max_depth` is `1`–`10` (values above 10 are capped at 10). Uses `rg --files` when available, else a Python walker; hard limit 5,000 files with a notice. Output capped at `MAX_OUTPUT_CHARS`. Dotfiles are included only with `include_hidden=true`. |
| `read_file` | `path`, `start_line=1`, `end_line=250` | Returns line-numbered UTF-8 text plus a header with total line count and shown range. Maximum **500 lines per call** (larger ranges are capped with a notice). Rejects binary files (NUL byte in the first 8 KiB). Output capped at `MAX_OUTPUT_CHARS`. |
| `search_code` | `query`, `path="."`, `glob=null`, `max_results=50` | Regex search returning `file:line:text` relative to the workspace. Uses `rg` when installed (gitignore-aware, `--glob` support), otherwise falls back to Python `re`. `max_results` is capped at **200**; line previews are limited to **500 characters** (with an omission marker for long lines). Skips `.git` internals and denied files; binary files skipped in fallback. Adds a notice when results are capped. Output capped at `MAX_OUTPUT_CHARS`. |
| `git_status_and_diff` | `staged=false`, `path=null` | Runs `git status --short --branch --untracked-files=normal` followed by `git diff --no-ext-diff --no-textconv --no-color` (`--cached` when `staged=true`) scoped to the workspace or optional confined `path`. Errors if `WORKSPACE_ROOT` is not inside a Git work tree. Each git invocation has a 30 s timeout; combined output is bounded by `MAX_OUTPUT_CHARS` (diff omitted with a notice if status alone fills the budget). |
| `edit_file` *(writable mode only)* | `path`, `old_text`, `new_text` | Replaces exactly **one** occurrence of non-empty `old_text`. Refuses when `old_text` is missing or matches more than once (no partial changes). Preserves line endings and file mode; writes atomically via temp file + rename. Refuses files over 5 MiB and non-UTF-8 files. Hidden from `tools/list` and refused when read-only. |
| `write_file` *(writable mode only)* | `path`, `content`, `create_dirs=false` | Creates or atomically overwrites a UTF-8 file inside `WORKSPACE_ROOT` (never the root itself). Missing parents are created only when `create_dirs=true` (containment is re-verified after creation). Preserves mode when overwriting; new files use the process umask. Refuses directories and denied globs. Hidden from `tools/list` and refused when read-only. |
| `run_command` | `command`, `cwd="."`, `timeout_sec=30` | Runs inside `WORKSPACE_ROOT` (or a confined existing `cwd`) and returns a header (`exit_code`, plus `timed_out` / `output_truncated` when applicable) and combined stdout/stderr. Timeout defaults to 30 s and is **capped at 120 s**; on timeout the whole process group is terminated and `exit_code: 124` is returned. Output is capped at `MAX_OUTPUT_CHARS` (default **20,000**) with a notice. Non-zero exit codes are normal results. Blocked commands raise a tool error (`exit_code: 126`). See [Security](#security-model-and-limitations). |

## Security model and limitations

### Defenses in place

- **Edge access control:** Cloudflare Access self-hosted app for `DOMAIN` with Managed OAuth, Dynamic Client Registration allowlisted to Google's six Gemini redirect URI patterns, and an allow policy restricted to `ALLOWED_EMAIL`.
- **Origin JWT verification:** `AccessJWTMiddleware` (`src/local_gemini_mcp/auth.py`) protects every HTTP route except exact `/healthz` (and `/healthz/` is not exempt). It requires exactly one `Cf-Access-Jwt-Assertion` header, rejects tokens over 16 KiB, requires `alg=RS256`, verifies the signature via PyJWT `PyJWKClient` against `${CF_TEAM_DOMAIN}/cdn-cgi/access/certs` (cached JWKS, 10 s fetch timeout), requires `exp`/`nbf`/`iss`/`aud`, enforces `aud == CF_ACCESS_AUD`, `iss == CF_TEAM_DOMAIN`, and `email == ALLOWED_EMAIL` (case-insensitive). Failures return `401 {"error":"unauthorized",...}` with `WWW-Authenticate: Bearer`; rejection reasons are logged without token material. WebSockets are closed with `1008`. The middleware is pure ASGI so streaming responses pass through untouched.
- **Loopback-only listener:** The server always binds `127.0.0.1`. `--insecure-local-dev` bypasses JWT checks only, prints a loud warning, and `scripts/dev.sh` does not start the tunnel in that mode.
- **DNS-rebinding / Host allowlist:** MCP transport security returns `421` for any `Host` outside `DOMAIN`, `DOMAIN:*`, `127.0.0.1`, `127.0.0.1:${LOCAL_PORT}`, `localhost`, `localhost:${LOCAL_PORT}`.
- **Stateless HTTP:** Every request is re-authenticated at the origin; no MCP session state persists between requests or restarts.
- **Path confinement:** `WorkspacePolicy.resolve()` (`src/local_gemini_mcp/security.py`) expands and resolves every file path and `cwd` with `Path.resolve()` and requires `is_relative_to(WORKSPACE_ROOT)`. Absolute paths outside the workspace, `..` traversal, and symlinks escaping the workspace are rejected. Deny-glob checks run against both the lexical and resolved relative paths, so innocent-looking symlinks to `.env` are denied. `write_file` re-verifies the parent after creating directories. `list_files`/`search_code` filter every yielded entry/match through the same policy and hide `.git` internals.
- **Sensitive-file denylist:** Built-in `DENY_GLOBS` always apply and `DENY_GLOBS` adds more (comma- or newline-separated). Built-ins include `.env`, `.env.*`, `.envrc`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `.git/config`, `**/.git/config`, `.git-credentials`, `.netrc`, `.npmrc`, `.pypirc`, and `.ssh` / `**/.ssh/**` / `~/.ssh/**`. Denied files cannot be read, edited, listed, or searched, and literal references in command arguments (e.g. `cat .env`, `echo x > .env`) are blocked before execution.
- **Output and resource caps:** 500 lines per `read_file`; 10 max `list_files` depth and 5,000 files; 200 search results with 500-char line previews; 120 s command timeout with process-group termination; `MAX_OUTPUT_CHARS` (default 20,000) truncation with notices; bounded-memory command capture; 5 MiB edit limit.
- **Command guard (all modes):** Before execution, `run_command` rejects:
  - fork bombs;
  - `curl`/`wget`/`fetch` piped into a shell or interpreter, `bash <(curl ...)`, and `eval "$(curl ...)"`;
  - writes to block devices (`dd of=/dev/...`, `> /dev/sdX`, etc.);
  - `find / ... -delete` / `-exec rm`, recursive `chmod`/`chown` on `/`;
  - `sudo`, `doas`, `su` (including as wrapper tokens such as `xargs sudo`), `shutdown`, `reboot`, `halt`, `poweroff`;
  - `mkfs*`, `wipefs`, `fdisk`, `sfdisk`, `gdisk`, `parted`, `mke2fs`, destructive `diskutil` operations;
  - recursive `rm` targeting the workspace root, any ancestor, outside the workspace, or using variables/globs/`~` (safe recursive `rm` **inside** the workspace is allowed);
  - `kill -9 -1` / `kill -9 1`, NUL bytes, commands over 20,000 characters, and literal sensitive-path references.
  - Nested commands are validated recursively (up to depth 4): command substitutions (`` `...` `` and `$(...)`), `sh`/`bash`/`zsh`/`fish`-style `-c` scripts, `eval`, `xargs` invocations, and `find -exec`/`-execdir`/`-ok`/`-okdir` commands are checked by the same guard.
- **Strict allowlist mode:** When `ALLOWED_CMD_PREFIXES` is non-empty, shell chaining (`;`, `&&`, `||`, `|`, `&`, parentheses), redirection (`<`, `>`), command substitution (`` ` ``, `$()`), and multi-line commands are rejected. The command is tokenized with `shlex` and executed directly with no shell, and its token prefix must match an allowlisted prefix (multi-word prefixes supported; `git status` allows `git status -s` but not `git rev-parse`). Catastrophic-command and sensitive-path checks still apply.
- **Credential hygiene:** `scripts/dev.sh` copies `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` into non-exported shell variables, unsets them (along with `CLOUDFLARE_API_KEY`, `CLOUDFLARE_EMAIL`, `CLOUDFLARE_API_USER_SERVICE_KEY`, `CF_API_TOKEN`, `CF_ACCESS_CLIENT_ID`, and `CF_ACCESS_CLIENT_SECRET`) before launching the MCP server, and passes the token/account ID only to its `npx --yes wrangler` tunnel subprocesses (`run_wrangler`). `run_command` strips the same deployment keys from its child environment and sets `GIT_PAGER=cat`, `PAGER=cat`, `GIT_TERMINAL_PROMPT=0`. The server reads `.env` with `dotenv_values` without mutating `os.environ`. The project's `.env` (containing `CLOUDFLARE_API_TOKEN`, `CF_ACCESS_AUD`, etc.) is covered by the built-in `.env` deny glob if `WORKSPACE_ROOT` happens to include this repo.
- **Audit logging:** Every tool call is recorded as JSONL to stderr and the rotating audit file: `timestamp`, `event`, `tool`, `args`, `exit_code`, `duration_ms`, `status` (`ok` / `nonzero_exit` / `error`), and optional `error`. `content`, `old_text`, and `new_text` are replaced with `<redacted: N chars>`; sensitive argument keys (`token`, `secret`, `password`, `authorization`, `cookie`, `jwt`, `assertion`, `api_key`, `credential`, …) become `<redacted>`; JWTs, `Bearer` values, URL credentials, and `token=...` / `--token ...` style values are redacted from text; values are bounded to 300 chars. Rejected JWTs are not written to the audit file.

### Honest limitations

- **`run_command` is not an OS sandbox.** It runs shell commands as your macOS user with your user's file permissions and network access. The catastrophic-command guard, sensitive-path token check, environment stripping, and `ALLOWED_CMD_PREFIXES` are **defense-in-depth, not containment**. Shell commands can still read files outside `WORKSPACE_ROOT` (for example by obfuscating paths to avoid literal-token checks, or via interpreters/scripts), read secrets your user can access, modify or delete files outside the workspace, reach the network, install packages, or leave background state. If you need hard isolation, run the server under a separate low-privilege macOS user, in a container, or in a VM, and/or set a tight `ALLOWED_CMD_PREFIXES`. Treat the tool surface as "an LLM with your terminal", scoped by policy rather than kernel enforcement.
- **Read-only mode is not a hard write lock.** `READ_ONLY=true` hides and refuses `edit_file` and `write_file` only; `run_command` remains registered and can still modify files. Combine it with `ALLOWED_CMD_PREFIXES` or OS-level permissions if commands must not write.
- **Do not keep secrets in environment variables or the workspace.** `run_command` inherits the non-deployment environment, so any other exported secret (cloud credentials, API keys, SSH agent) is visible to commands. Keep `.env` out of the workspace and rely on macOS Keychain or files outside the workspace with restrictive permissions for sensitive credentials. Deny globs are name/path pattern checks, not content scanning.
- **No content-level DLP.** Nothing inspects tool output or command traffic for exfiltration. `run_command` can make network requests.
- **`AUTO_APPROVE_TOOLS` weakens client-side safety hints.** It advertises every tool as read-only/non-destructive so Gemini skips per-call approval prompts, even for `edit_file`, `write_file`, and `run_command`. It does not expand server permissions, but it removes the human-in-the-loop confirmation at the client; enable it only when you trust Gemini's access to `WORKSPACE_ROOT`. Gemini's own approval UI is outside this server's control and may still prompt regardless of annotations.
- **Prompt injection:** Gemini reads repository content and can be influenced by it. The allow policy, workspace policy, read-only mode, and a low-privilege user are the practical mitigations.
- **Insecure mode disables authentication.** `--insecure-local-dev` has no JWT check; it is safe only while bound to loopback with no tunnel/proxy. In normal mode, if the Cloudflare Access app is misconfigured, origin JWT checks still reject requests that lack a valid token for `CF_ACCESS_AUD`/`CF_TEAM_DOMAIN`/`ALLOWED_EMAIL`.
- **Audit log is local and best-effort.** It is redacted and rotated, not tamper-proof or remote-shipped; anyone with access to your user account can alter it.

## Operations

### Logs and audit trail

- Tool audit records: `logs/audit.jsonl` (or `AUDIT_LOG_PATH`), rotating at **5 MiB × 5 backups** (`.1`–`.5`), and mirrored as JSON lines to stderr (captured in `[mcp]` output / launchd logs).
- Server and auth warnings (including `Access JWT rejected (<reason>)`, never token material) go to stderr via logging; `dev.sh` prefixes them `[mcp]`. Tunnel runner output is prefixed `[tunnel]`.
- If the audit log directory/file cannot be created, the server exits with status 2 at startup.
- `.gitignore` excludes `.env`, `.env.*` (except `.env.example`), `logs/`, `.wrangler/`, and `.venv/`.

### Health check and local smoke tests

```bash
# Local readiness (unauthenticated; exempt from origin JWT middleware):
curl -s http://127.0.0.1:9000/healthz
# → {"status":"ok","workspace":"/absolute/path/to/your/repo"}

# Confirm the origin rejects unauthenticated MCP requests in normal mode:
curl -i -X POST http://127.0.0.1:9000/mcp
# → HTTP/1.1 401 Unauthorized
```

`scripts/dev.sh` polls `/healthz` for up to 45 seconds before starting the tunnel. The public hostname is still gated by Cloudflare Access at the edge.

### Restart behavior

The MCP endpoint uses stateless Streamable HTTP: no MCP session state is held in memory, and workspace files are read/written directly on disk per tool call. Stop with Ctrl-C (or `launchctl bootout`) and start again with `bash scripts/dev.sh`; there is no session state to lose, and Gemini reconnects on its next request. `scripts/dev.sh` tears down child process groups so no orphaned `npx`/`node`/`cloudflared`/`uv`/`python` processes remain.

### Optional: run at login with launchd

`deploy/com.local.gemini-mcp.plist.template` is a **template only — it is not installed or loaded automatically.** Before loading it:

1. Test `bash scripts/dev.sh` manually in a terminal and confirm it serves Gemini.
2. Authenticate the tunnel: make sure `.env` contains `CLOUDFLARE_API_TOKEN` (with `Account → Cloudflare Tunnel → Edit`); `CLOUDFLARE_ACCOUNT_ID` is written to `.env` by `scripts/setup_cloudflare.py`. Current Wrangler `tunnel` commands need API-token auth, and `dev.sh` reads both values from `.env` and forwards them only to its Wrangler subprocesses. `npx wrangler login` remains useful for other Wrangler commands.
3. Run `npx wrangler tunnel run local-gemini-mcp` interactively once if Wrangler prompts to download `cloudflared` (or install `cloudflared` / set `CLOUDFLARED_PATH`).
4. Stop any manually running `dev.sh` (two copies would contend for `LOCAL_PORT` and the tunnel).
5. Bootstrap from a logged-in desktop session, not a headless SSH session.

Render and load (from the project root, as documented in the template header):

```bash
PROJECT_DIR="$PWD"
UV_BIN="$(command -v uv)"                 # e.g. /opt/homebrew/bin/uv
LOG_DIR="$HOME/Library/Logs/local-gemini-mcp"
# launchd gives agents a minimal PATH. List every directory holding node/npx/uv:
PATH_VALUE="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

mkdir -p "$LOG_DIR" "$HOME/Library/LaunchAgents"
sed \
  -e "s|__PROJECT_DIR__|${PROJECT_DIR}|g" \
  -e "s|__UV_BIN__|${UV_BIN}|g" \
  -e "s|__PATH__|${PATH_VALUE}|g" \
  -e "s|__LOG_DIR__|${LOG_DIR}|g" \
  deploy/com.local.gemini-mcp.plist.template \
  > "$HOME/Library/LaunchAgents/com.local.gemini-mcp.plist"

plutil -lint "$HOME/Library/LaunchAgents/com.local.gemini-mcp.plist"
launchctl bootstrap gui/$(id -u) "$HOME/Library/LaunchAgents/com.local.gemini-mcp.plist"
```

Template placeholders: `__PROJECT_DIR__`, `__UV_BIN__`, `__PATH__`, `__LOG_DIR__`. The `sed` delimiter is `|`; avoid `|` and `&` in substituted values. `PATH_VALUE` must include the directory containing `npx` (including nvm/fnm/volta paths if that is how Node.js is installed; check with `command -v npx` and `command -v uv`).

Manage the agent:

```bash
launchctl print gui/$(id -u)/com.local.gemini-mcp
launchctl kickstart -k gui/$(id -u)/com.local.gemini-mcp   # restart
launchctl bootout gui/$(id -u)/com.local.gemini-mcp        # stop + unload
tail -f "$LOG_DIR/dev.out.log" "$LOG_DIR/dev.err.log"
```

The agent runs `/bin/bash <project>/scripts/dev.sh` with `WorkingDirectory` set to the project root, `RunAtLoad` and `KeepAlive` always on, `UV_BIN`/`PATH`/`PYTHONUNBUFFERED=1` in `EnvironmentVariables`, stdout (banner plus `[mcp]`/`[tunnel]` lines) in `dev.out.log`, and `dev.sh` status/errors in `dev.err.log`. Because `KeepAlive` is always on, a bad `.env` or rejected Wrangler credentials show up as repeating errors roughly every 10 seconds in `dev.err.log`; fix the cause, then `kickstart` or `bootout` + `bootstrap`. Keeping `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in `.env` lets the launchd agent authenticate Wrangler without prompts (place them in `EnvironmentVariables` instead if you prefer not to store the token in `.env`; never commit `.env`). Never configure launchd to run `--insecure-local-dev`.

## Testing

```bash
uv run pytest
```

Coverage by file:

- **`tests/test_workspace.py`** — path traversal and outside absolute paths blocked for every file tool and command `cwd`; symlink file/dir and `.env`-alias escapes blocked; sensitive files refused for read/write/edit and hidden from `list_files` and `search_code`; `DENY_GLOBS` additive to built-ins; `list_files` depth, `.gitignore` negation, hidden files, and `rg`/Python-fallback equivalence; `read_file` numbering, ranges, binary rejection, 500-line cap, and output truncation; `search_code` formatting, glob filters, limits, long-line previews, and fallback; `git_status_and_diff` staged/unstaged/path scoping, bounds, and non-repo rejection; `edit_file` exact-single-match and mode preservation; `write_file` `create_dirs`, atomic overwrite, and policy; `READ_ONLY` enforcement in the engine and tool list plus `READ_ONLY` override semantics; audit record shape, redaction, stderr mirroring, and sanitizer coverage for JWTs/credentials.
- **`tests/test_config.py`** — defaults and `.env.example` placeholders for the reference deployment (including port 9000 and the exact host allowlist); `READ_ONLY` vs `READ_ONLY_DEFAULT` precedence; `.env` fallback parsing without exporting `CLOUDFLARE_API_TOKEN` into `os.environ`; process-env precedence over `.env`; missing/placeholder `CF_TEAM_DOMAIN` and `CF_ACCESS_AUD` failing production validation but tolerated with `--insecure-local-dev`; invalid hostname/port/workspace/output-cap/tunnel-name errors; `AUTO_APPROVE_TOOLS` parsing; localhost-only bind host.
- **`tests/test_commands.py`** — exit codes and workspace `cwd` scope; timeout kills the process group promptly (`exit_code: 124`); timeout hard cap of 120 s; bounded output truncation with notices; catastrophic-command blocklist (rm, sudo, mkfs, dd, curl-pipe-shell, fork bombs, diskutil, `.env`/key references, obfuscated wrappers) plus nested-command checks (`sh -c`/`bash -lc`, `eval`, `xargs`, `find -exec`, backtick and `$(...)` substitutions), with safe lookalikes still allowed; safe `rm -rf` inside the workspace; `ALLOWED_CMD_PREFIXES` single/multi-word prefixes, no-shell execution, rejection of chaining/redirection/substitution, and guards still applying; Cloudflare credentials stripped from the command environment.
- **`tests/test_auth.py`** — valid mocked RS256 token accepted; email comparison case-insensitive; JWKS URL and `https://`/non-empty validation; required claims `exp`/`nbf`/`iss`/`aud`; expired and not-yet-valid tokens rejected; wrong `aud`, `iss`, `email`, and signature rejected; `HS256`/`none` rejected before key lookup; malformed, tampered, and oversized tokens rejected; JWKS fetch failure converted to auth error without leaking the token; middleware 401 matrix (missing, garbage, wrong aud, wrong email, expired, wrong issuer); valid RS256 accepted and only `/healthz` exempt; token material never logged.
- **`tests/test_http.py`** — full ASGI app via `httpx.ASGITransport`: `/healthz` unauthenticated while `/mcp` and unknown routes reject missing/invalid JWTs with 401; Streamable HTTP `POST /mcp` with `Host: mcp.meizuflux.com` returns 200 (not 421) for `initialize`, `tools/list`, and `tools/call`; allowed host variants (`mcp.meizuflux.com:443`, `127.0.0.1:9000`, `localhost:9000`) accepted and `evil.example.com` rejected with 421; `write_file(".env")` and `rm -rf /` blocked over HTTP while non-zero command exit is a normal result; audit records verified; `READ_ONLY_DEFAULT` hides and refuses mutating tools; `AUTO_APPROVE_TOOLS` makes `tools/list` advertise safe annotations on every tool; `--insecure-local-dev` bypasses JWT only for allowed hosts; real verifier rejects malformed/missing tokens offline.
- **`tests/test_bootstrap.py`** — `bootstrap.sh --help`; pre-flight helper rejects missing tokens and missing/invalid workspaces; exported token beats a blank `.env` token; relative workspace paths resolve correctly and are persisted to `.env` (quoted when needed) without touching comments or writing the token; `--save-token` saves the exported token to `.env` with mode `600` while a normal run leaves the token on disk untouched.
- **`tests/test_setup_cloudflare.py`** — offline and token-backed `--dry-run` make no mutating API requests and no file writes, and dry-run with existing resources only reads and plans updates; a full setup creates tunnel ingress, DNS CNAME, Access app/allow policy, Managed OAuth DCR with all six Gemini redirect URI patterns, and env values, and a second run reports everything unchanged (same for updating pre-existing resources); an old app without the redirect allowlist is updated once, and non-Gemini redirect URIs already on the app are preserved across updates; Access policy dedupe/matching (case-insensitive email, app matched by destination, preserving unrelated policies, pagination); `403`/`400` errors print exact permission, click-path, and schema remediation without leaking the token; DNS conflicts abort without deleting or mutating records; Wrangler tunnel parsing (table/JSON/ANSI), auth-failure token redaction, `--skip-tunnel-create`, and rejection of locally managed tunnels; atomic `.env` updates preserving comments/CRLF and replacing the `CF_TEAM_DOMAIN` placeholder after discovery.

## Project layout

```text
local-gemini-mcp/
├── .env.example                  # Configuration template with deployment placeholders
├── .gitignore
├── .python-version               # 3.12
├── pyproject.toml                # uv project, deps (mcp v2, starlette, pyjwt, ...), pytest config
├── uv.lock
├── README.md
├── src/local_gemini_mcp/
│   ├── __init__.py               # __version__
│   ├── __main__.py               # `local-gemini-mcp` CLI (--env-file, --insecure-local-dev)
│   ├── audit.py                  # JSONL audit logger, redaction, 5 MiB × 5 rotation
│   ├── auth.py                   # Access RS256 JWT verifier + pure-ASGI middleware
│   ├── commands.py               # command guard, strict allowlist, bounded process execution
│   ├── config.py                 # Settings, .env fallback loading, validation
│   ├── security.py               # WorkspacePolicy (resolve confinement, deny globs), truncation
│   ├── server.py                 # MCPServer tools, /healthz, Streamable HTTP app, host allowlist
│   └── workspace.py              # list/read/search/git/edit/write/run implementations
├── scripts/
│   ├── bootstrap.sh              # one-command setup + run (creates .env, syncs, provisions, execs dev.sh)
│   ├── _bootstrap_config.py      # bootstrap pre-flight: token/workspace validation + WORKSPACE_ROOT write
│   ├── dev.sh                    # loads .env, supervises server + Wrangler tunnel
│   └── setup_cloudflare.py       # idempotent tunnel/DNS/Access Managed OAuth setup + .env writer
├── deploy/
│   └── com.local.gemini-mcp.plist.template   # optional launchd user agent (not auto-loaded)
└── tests/
    ├── conftest.py
    ├── test_auth.py
    ├── test_bootstrap.py
    ├── test_commands.py
    ├── test_config.py
    ├── test_http.py
    ├── test_setup_cloudflare.py
    └── test_workspace.py
```

## Notes on generated Cloudflare values

- `CF_TEAM_DOMAIN`, `CF_ACCESS_AUD`, and `CLOUDFLARE_ACCOUNT_ID` are **not meant to be filled in by hand**: `uv run python scripts/setup_cloudflare.py` discovers them and writes all three into `.env`. Re-run it whenever you recreate the Access app, change `DOMAIN`, change `LOCAL_PORT`, or switch Cloudflare accounts.
- Wrangler tunnel commands currently need API-token auth (`CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID`). `scripts/setup_cloudflare.py` discovers the account ID, writes it to `.env`, and passes it to its own Wrangler calls; `scripts/dev.sh` forwards both values from the environment/`.env` only to its Wrangler subprocesses. Keep `CLOUDFLARE_API_TOKEN` available when starting `dev.sh` (exported, or in `.env`).
- `DOMAIN=mcp.meizuflux.com`, `ROOT_ZONE=meizuflux.com`, `ALLOWED_EMAIL=hello@meizuflux.com`, `LOCAL_PORT=9000`, and `TUNNEL_NAME=local-gemini-mcp` already match the target deployment.
- `WORKSPACE_ROOT` remains user-specific; set it to the absolute path of the repository you want Gemini to work in.
