# local-gemini-mcp

Give Gemini access to a local folder through a secure, self-hosted MCP server.

- Runs on `127.0.0.1:9000` on your Mac.
- Exposed to Gemini through a Cloudflare Tunnel and Cloudflare Access.
- No browser cookies, unofficial Gemini proxies, or third-party relays.
- Gemini can only access the single folder you configure.

```text
Gemini → Cloudflare Access (OAuth) → Cloudflare Tunnel → local server → your folder
```

## Quick start

### Prerequisites

- macOS
- [`uv`](https://docs.astral.sh/uv/)
- Node.js (`npx`)
- `curl` and `git`
- Optional: `rg` (ripgrep) for faster search

### 1. Create a Cloudflare API token

In the Cloudflare dashboard: **My Profile → API Tokens → Create Token → Create Custom Token**.

Grant these permissions:

| Scope | Permission | Level |
|---|---|---|
| Zone | Zone | Read |
| Zone | DNS | Edit |
| Account | Cloudflare Tunnel | Edit |
| Account | Access: Apps and Policies | Edit |
| Account | Access: Organizations, Identity Providers, and Groups | Read |

Limit the account to your Cloudflare account and the zone to your domain's zone.

### 2. Run the setup script

```bash
cd local-gemini-mcp
./scripts/bootstrap.sh /absolute/path/to/your/repo
```

If `CLOUDFLARE_API_TOKEN` is not already exported, the script prompts for it once and saves it to the gitignored `.env`.

The script:

1. Creates `.env` and sets `WORKSPACE_ROOT` to your folder.
2. Installs dependencies with `uv sync`.
3. Creates the Cloudflare Tunnel, DNS record, Access app, and OAuth settings.
4. Writes `CF_TEAM_DOMAIN`, `CF_ACCESS_AUD`, and `CLOUDFLARE_ACCOUNT_ID` into `.env`.
5. Starts the server and tunnel and prints your public MCP URL.

### 3. Connect Gemini

1. Open <https://gemini.google.com>.
2. Go to **Settings → Connected Apps → Custom apps → Add a custom app**.
3. Set **Server URL** to the printed URL (for example `https://mcp.meizuflux.com/mcp`).
4. Leave **Client ID** and **Client Secret** blank.
5. Sign in with the email configured in `ALLOWED_EMAIL`.

### 4. Use it every day

```bash
bash scripts/dev.sh
```

Keep that terminal running while using Gemini. Press Ctrl-C to stop.

Optional: if you don't want Gemini to ask for approval on every tool call, set this in `.env` and restart:

```dotenv
AUTO_APPROVE_TOOLS=true
```

## Configuration

Edit `.env` (gitignored). `.env.example` is the template.

| Variable | Default | What it does |
|---|---|---|
| `WORKSPACE_ROOT` | required | The only folder Gemini can access. Must be an absolute path. |
| `DOMAIN` | `mcp.meizuflux.com` | Public hostname for the MCP server. |
| `ROOT_ZONE` | `meizuflux.com` | Cloudflare zone that owns `DOMAIN`. |
| `ALLOWED_EMAIL` | `hello@meizuflux.com` | The single email allowed to use the server. |
| `CF_TEAM_DOMAIN` | auto-filled | Cloudflare Zero Trust team domain. |
| `CF_ACCESS_AUD` | auto-filled | Cloudflare Access application audience tag. |
| `CLOUDFLARE_ACCOUNT_ID` | auto-filled | Cloudflare account ID for Wrangler tunnel commands. |
| `CLOUDFLARE_API_TOKEN` | secret | Scoped Cloudflare API token. Never commit it. |
| `TUNNEL_NAME` | `local-gemini-mcp` | Cloudflare Tunnel name. |
| `LOCAL_PORT` | `9000` | Local loopback port. |
| `READ_ONLY` / `READ_ONLY_DEFAULT` | `false` | Hide and refuse `edit_file`, `multi_edit`, `move_file`, and `delete_file`. `run_command` is still available. |
| `AUTO_APPROVE_TOOLS` | `false` | Advertise all tools as safe so Gemini stops prompting for approval. |
| `DENY_GLOBS` | empty | Extra comma-separated file patterns to block. Built-in patterns always apply. |
| `ALLOWED_CMD_PREFIXES` | empty | Optional comma-separated command allowlist, e.g. `"git,uv run pytest,ls"`. |
| `MAX_OUTPUT_CHARS` | `20000` | Cap for tool and command output. |
| `AUDIT_LOG_PATH` | `logs/audit.jsonl` | Rotating audit log location. |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`. |

After changing `DOMAIN`, `LOCAL_PORT`, `TUNNEL_NAME`, or `ALLOWED_EMAIL`, re-run:

```bash
uv run python scripts/setup_cloudflare.py
```

## MCP tools

Twelve tools are registered. `edit_file`, `multi_edit`, `move_file`, `delete_file`, and `write_file` are hidden in read-only mode.

| Tool | What it does |
|---|---|
| `list_files` | List files in the workspace. Respects `.gitignore` and deny patterns. |
| `read_file` | Read a text file with line numbers (max 500 lines per call). |
| `search_code` | Search file contents with a regex (max 200 results). |
| `find_files` | Find files by glob pattern (e.g. `**/*.py`), respecting `.gitignore` and deny patterns. |
| `git_status_and_diff` | Show git status and a bounded diff. |
| `edit_file` | Replace exactly one occurrence of text in a file. |
| `multi_edit` | Apply multiple exact replacements across files atomically (validates all before writing). |
| `move_file` | Move or rename a file; refuses overwrite unless `overwrite=true`. |
| `delete_file` | Delete a regular file (directories refused). |
| `write_file` | Create or overwrite a file. |
| `run_command` | Run a shell command in the workspace (timeout max 120 s). |
| `batch_run` | Run up to 25 existing tool calls in one request (sequentially; default 60s deadline, max 90s; per-call errors reported). |

All paths and `cwd` values are confined to `WORKSPACE_ROOT`. Sensitive files like `.env`, keys, and `.ssh` are blocked.

`batch_run` takes `calls: [{tool, args}, ...]` and executes them in order, which is useful for reducing Gemini's tool-call count. Each sub-call goes through the same workspace, read-only, command-safety, and audit rules as a direct call; the combined output is capped by `MAX_OUTPUT_CHARS`. Batches have an overall `timeout_sec` deadline (default 60, capped at 90); calls not started before the deadline are returned as `not run`, and `run_command` timeouts inside a batch are clamped to the remaining deadline.

By default, mutating tools are marked destructive. With `AUTO_APPROVE_TOOLS=true`, every tool advertises read-only/non-destructive MCP annotations so Gemini stops asking for approval. This only changes client hints; server-side restrictions still apply.

## Security

What is protected:

- Cloudflare Access verifies your email via OAuth before requests reach the server.
- The origin verifies the Cloudflare Access JWT on every route except `/healthz`.
- The server binds only to `127.0.0.1`.
- File paths are confined to `WORKSPACE_ROOT`; symlink and traversal escapes are blocked.
- Sensitive files are denied for read, write, edit, list, and search.
- `run_command` blocks catastrophic commands, sensitive-path references, and credential environment variables.
- Tool calls are audit logged with secrets redacted.

Important limitations:

- **`run_command` is not a sandbox.** It runs as your macOS user and can reach the network or files your user can access. Use `ALLOWED_CMD_PREFIXES` and a low-privilege user for stronger isolation.
- **Read-only mode is not a hard lock.** It only hides `edit_file`, `multi_edit`, `move_file`, `delete_file`, and `write_file`; `run_command` can still modify files.
- **`AUTO_APPROVE_TOOLS` removes the client-side approval prompt.** Enable it only if you trust Gemini with the workspace.
- **Do not put secrets in the workspace.** Deny patterns are name-based, not content scanning.
- **Prompt injection is possible.** Gemini reads repository content and can be influenced by it.

## Troubleshooting

| Problem | Fix |
|---|---|
| `401 unauthorized` from `/mcp` | Re-run `uv run python scripts/setup_cloudflare.py`; confirm `ALLOWED_EMAIL`; check `[mcp]` logs for `Access JWT rejected`. |
| `421 Misdirected Request` | Use the configured `DOMAIN` URL. Re-run setup after changing `DOMAIN` or `LOCAL_PORT`. |
| Gemini says redirect URL rejected | Re-run `uv run python scripts/setup_cloudflare.py` to refresh the six Google OAuth redirect patterns. |
| Setup script returns `403` | The Cloudflare token is missing a permission or scoped to the wrong account/zone. |
| DNS conflict during setup | Remove or rename the existing DNS record at `DOMAIN`; the script never deletes records. |
| Wrangler tunnel auth fails | Make sure `CLOUDFLARE_API_TOKEN` is exported or in `.env`. |
| Tunnel exits immediately | Run `npx wrangler tunnel run <TUNNEL_NAME>` once interactively to let it download `cloudflared`. |
| Gemini cannot connect | Confirm `curl http://127.0.0.1:9000/healthz` works and `[tunnel]` logs show no errors. |
| Port `9000` in use | Change `LOCAL_PORT` in `.env`, re-run setup, and restart `dev.sh`. |

## Manual setup

Use this if you prefer running each step yourself:

```bash
cp .env.example .env
# Edit WORKSPACE_ROOT in .env
export CLOUDFLARE_API_TOKEN="..."
uv sync
uv run python scripts/setup_cloudflare.py --dry-run   # preview
uv run python scripts/setup_cloudflare.py             # apply
bash scripts/dev.sh
```

The setup script is idempotent: running it again updates existing resources and reports anything already unchanged.

## Local-only testing

Test without Cloudflare (loopback only, no tunnel, authentication disabled):

```bash
bash scripts/dev.sh --insecure-local-dev
```

Never expose this mode through a tunnel or reverse proxy.

## Running at login (optional)

`deploy/com.local.gemini-mcp.plist.template` is an optional macOS launchd template. See the comments at the top of that file for install commands. Test `bash scripts/dev.sh` manually first.

## Development

```bash
just          # list recipes
just sync     # install/sync dependencies
just test     # run the test suite
```

The `justfile` also wraps `dev`, `dev-local`, `bootstrap`, and `setup-cloudflare`; plain `uv sync` / `uv run pytest` still work.

Project layout:

```text
src/local_gemini_mcp/
├── server.py      # MCP tools, HTTP app, host allowlist
├── workspace.py   # file, git, and command tool implementations
├── security.py    # workspace path confinement and deny globs
├── commands.py    # command guard and bounded execution
├── auth.py        # Cloudflare Access JWT verification
├── audit.py       # JSONL audit logging and redaction
├── config.py      # settings loading and validation
└── __main__.py    # CLI entry point

scripts/
├── bootstrap.sh            # one-command setup and run
├── dev.sh                  # run server + Cloudflare tunnel
├── setup_cloudflare.py     # create/update tunnel, DNS, Access, OAuth
└── _bootstrap_config.py    # bootstrap pre-flight helper
```
