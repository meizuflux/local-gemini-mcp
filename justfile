# local-gemini-mcp task runner
# Run `just` to list recipes.

default:
    @just --list

# Install/sync Python dependencies.
sync:
    uv sync

# Run the test suite (extra args are passed to pytest).
test *args:
    uv run pytest {{args}}

# Start the MCP server + Cloudflare tunnel.
dev *args:
    bash scripts/dev.sh {{args}}

# Start only the local MCP server without Cloudflare Access verification.
dev-local:
    bash scripts/dev.sh --insecure-local-dev

# Run the first-time bootstrap (pass WORKSPACE_ROOT and/or --setup-only).
bootstrap *args:
    bash scripts/bootstrap.sh {{args}}

# Create/update Cloudflare tunnel, DNS, Access, and OAuth settings.
setup-cloudflare *args:
    uv run python scripts/setup_cloudflare.py {{args}}

# Run the MCP server directly without the tunnel supervisor.
server *args:
    uv run local-gemini-mcp {{args}}

# Remove local Python test/lint caches.
clean:
    rm -rf .pytest_cache .ruff_cache
    find src tests scripts -type d -name __pycache__ -prune -exec rm -rf {} +
