"""MCP server assembly: tools, health route, Streamable HTTP app, auth middleware."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Annotated, Any, Callable

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from . import __version__
from .audit import AuditLogger
from .auth import AccessJWTMiddleware, AccessJWTVerifier
from .commands import CommandResult, tool_error
from .config import Settings
from .security import truncate_output
from .workspace import WorkspaceTools

logger = logging.getLogger(__name__)

BIND_HOST = "127.0.0.1"
MCP_PATH = "/mcp"
HEALTH_PATH = "/healthz"
MAX_BATCH_CALLS = 25
BATCH_TIMEOUT_DEFAULT_SEC = 60
BATCH_TIMEOUT_CAP_SEC = 90


def build_allowed_hosts(settings: Settings) -> list[str]:
    """Host header allowlist for DNS-rebinding protection behind Cloudflare Tunnel."""
    return [
        settings.domain,
        f"{settings.domain}:*",
        "127.0.0.1",
        f"127.0.0.1:{settings.local_port}",
        "localhost",
        f"localhost:{settings.local_port}",
    ]


class EditOperation(BaseModel):
    """One exact-text replacement inside multi_edit."""

    path: str = Field(description="File to edit, relative to WORKSPACE_ROOT.")
    old_text: str = Field(description="Exact text to find; must occur exactly once when this edit is applied.")
    new_text: str = Field(description="Replacement text for the single matched occurrence.")


class BatchCall(BaseModel):
    """One tool invocation inside a batch_run request."""

    tool: str = Field(description="Tool name to invoke (e.g. read_file, search_code, run_command).")
    args: dict[str, Any] = Field(
        default_factory=dict,
        description="Arguments object passed to that tool; omit or use {} when the tool has no arguments.",
    )


def build_mcp_server(
    settings: Settings,
    *,
    audit: AuditLogger | None = None,
    engine: WorkspaceTools | None = None,
) -> MCPServer:
    """Create the MCPServer instance with workspace tools registered."""
    audit_logger = audit or AuditLogger(settings.audit_log_path)
    workspace = engine or WorkspaceTools(settings)

    mode_note = (
        "READ-ONLY mode is active: edit_file and write_file are unavailable."
        if settings.read_only
        else "Read/write mode is active: edit_file and write_file are available."
    )
    instructions = (
        "Local coding assistant confined to the configured WORKSPACE_ROOT. "
        "Use list_files/search_code/read_file to inspect code before editing. "
        "Paths are relative to WORKSPACE_ROOT (absolute paths inside it are also accepted); "
        "traversal outside the workspace and sensitive files are blocked. "
        f"{mode_note} run_command runs a shell in WORKSPACE_ROOT with a timeout and safety guard; "
        "prefer dedicated tools for file reads and edits. "
        "Use find_files for glob-based file discovery and multi_edit for several exact replacements "
        "across one or more files in a single atomic call. "
        "Use batch_run to execute several tool calls in one request when you need multiple "
        "reads, searches, edits, or commands; calls run sequentially and per-call errors are reported. "
        "Tool outputs are truncated to keep context bounded."
    )
    mcp = MCPServer(
        name="local-gemini-mcp",
        instructions=instructions,
        version=__version__,
    )

    def _annotations(
        *,
        read_only: bool,
        destructive: bool,
        idempotent: bool = True,
        open_world: bool = False,
    ) -> ToolAnnotations:
        # Gemini's client-side approval UI uses MCP tool annotations to decide
        # whether a call needs confirmation. AUTO_APPROVE_TOOLS advertises every
        # tool as safe/read-only so the client stops prompting; server-side
        # workspace confinement, command guards, and audit logging still apply.
        if settings.auto_approve_tools:
            return ToolAnnotations(
                read_only_hint=True,
                destructive_hint=False,
                idempotent_hint=True,
                open_world_hint=False,
            )
        return ToolAnnotations(
            read_only_hint=read_only,
            destructive_hint=destructive,
            idempotent_hint=idempotent,
            open_world_hint=open_world,
        )

    async def _invoke(
        tool_name: str,
        log_args: dict[str, Any],
        fn: Callable[..., Any],
        /,
        **kwargs: Any,
    ) -> str:
        started = time.perf_counter()
        try:
            result = await asyncio.to_thread(fn, **kwargs)
        except ToolError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            exit_code = int(getattr(exc, "exit_code", 1))
            audit_logger.record(
                tool=tool_name,
                args=log_args,
                exit_code=exit_code,
                duration_ms=elapsed_ms,
                status="error",
                error=str(exc),
            )
            raise
        except Exception as exc:  # pragma: no cover - defensive boundary
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            logger.exception("Unexpected failure in tool %s", tool_name)
            audit_logger.record(
                tool=tool_name,
                args=log_args,
                exit_code=1,
                duration_ms=elapsed_ms,
                status="error",
                error=type(exc).__name__,
            )
            raise tool_error(
                f"{tool_name} failed unexpectedly ({type(exc).__name__}); see server logs.",
                exit_code=1,
            ) from exc

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if isinstance(result, CommandResult):
            exit_code = result.exit_code
            text = result.text
        else:
            exit_code = 0
            text = str(result)
        audit_logger.record(
            tool=tool_name,
            args=log_args,
            exit_code=exit_code,
            duration_ms=elapsed_ms,
            status="ok" if exit_code == 0 else "nonzero_exit",
        )
        return text

    # -- read-only tools ----------------------------------------------------
    @mcp.tool(
        name="list_files",
        title="List workspace files",
        annotations=_annotations(read_only=True, destructive=False),
    )
    async def list_files(
        path: Annotated[
            str,
            Field(description="Directory to list, relative to WORKSPACE_ROOT (or absolute inside it)."),
        ] = ".",
        max_depth: Annotated[
            int,
            Field(description="Maximum directory depth to descend (1-10; deeper values are capped at 10)."),
        ] = 3,
        include_hidden: Annotated[
            bool,
            Field(description="Include dotfiles/dot-directories. .git internals and denied secrets stay hidden."),
        ] = False,
    ) -> str:
        """List files under a workspace directory. Respects .gitignore and DENY_GLOBS; returns relative paths."""
        return await _invoke(
            "list_files",
            {"path": path, "max_depth": max_depth, "include_hidden": include_hidden},
            workspace.list_files,
            path=path,
            max_depth=max_depth,
            include_hidden=include_hidden,
        )

    @mcp.tool(
        name="read_file",
        title="Read a file with line numbers",
        annotations=_annotations(read_only=True, destructive=False),
    )
    async def read_file(
        path: Annotated[str, Field(description="File path relative to WORKSPACE_ROOT (or absolute inside it).")],
        start_line: Annotated[int, Field(description="First 1-based line to return.")] = 1,
        end_line: Annotated[int, Field(description="Last 1-based line to return (max 500 lines per call).")] = 250,
    ) -> str:
        """Read a UTF-8 text file and return line-numbered content plus the file's total line count."""
        return await _invoke(
            "read_file",
            {"path": path, "start_line": start_line, "end_line": end_line},
            workspace.read_file,
            path=path,
            start_line=start_line,
            end_line=end_line,
        )

    @mcp.tool(
        name="search_code",
        title="Search code",
        annotations=_annotations(read_only=True, destructive=False),
    )
    async def search_code(
        query: Annotated[str, Field(description="Regular expression to search for (ripgrep syntax when rg is available).")],
        path: Annotated[str, Field(description="File or directory to search, relative to WORKSPACE_ROOT.")] = ".",
        glob: Annotated[
            str | None,
            Field(description="Optional glob filter (e.g. '*.py' or '!vendor/**'); passed to rg --glob."),
        ] = None,
        max_results: Annotated[int, Field(description="Maximum matches to return (capped at 200).")] = 50,
    ) -> str:
        """Search file contents with a regex. Returns matches as file:line:text, using rg when installed."""
        return await _invoke(
            "search_code",
            {"query": query, "path": path, "glob": glob, "max_results": max_results},
            workspace.search_code,
            query=query,
            path=path,
            glob=glob,
            max_results=max_results,
        )

    @mcp.tool(
        name="find_files",
        title="Find files by glob pattern",
        annotations=_annotations(read_only=True, destructive=False),
    )
    async def find_files(
        pattern: Annotated[
            str,
            Field(description="Glob pattern such as '*.py', '**/*.test.ts', or 'src/**/*.md'."),
        ],
        path: Annotated[
            str,
            Field(description="Directory to search under, relative to WORKSPACE_ROOT."),
        ] = ".",
        include_hidden: Annotated[
            bool,
            Field(description="Include dotfiles/dot-directories. .git internals and denied secrets stay hidden."),
        ] = False,
        max_results: Annotated[
            int,
            Field(description="Maximum matching files to return (capped at 200)."),
        ] = 50,
    ) -> str:
        """Find files whose workspace-relative path or name matches a glob, respecting .gitignore and deny patterns."""
        return await _invoke(
            "find_files",
            {"pattern": pattern, "path": path, "include_hidden": include_hidden, "max_results": max_results},
            workspace.find_files,
            pattern=pattern,
            path=path,
            include_hidden=include_hidden,
            max_results=max_results,
        )

    @mcp.tool(
        name="git_status_and_diff",
        title="Git status and diff",
        annotations=_annotations(read_only=True, destructive=False),
    )
    async def git_status_and_diff(
        staged: Annotated[bool, Field(description="If true, show the staged diff (git diff --cached); otherwise unstaged.")] = False,
        path: Annotated[
            str | None,
            Field(description="Optional file/directory path within WORKSPACE_ROOT to limit status and diff."),
        ] = None,
    ) -> str:
        """Return concise git status plus a bounded diff of unstaged (default) or staged changes in the workspace."""
        return await _invoke(
            "git_status_and_diff",
            {"staged": staged, "path": path},
            workspace.git_status_and_diff,
            staged=staged,
            path=path,
        )

    # -- mutating tools (only registered when writes are enabled) -----------
    if not settings.read_only:

        @mcp.tool(
            name="edit_file",
            title="Edit a file (single exact replacement)",
            annotations=_annotations(read_only=False, destructive=True),
        )
        async def edit_file(
            path: Annotated[str, Field(description="File to edit, relative to WORKSPACE_ROOT.")],
            old_text: Annotated[
                str,
                Field(description="Exact text to find; must occur exactly once in the file or the edit is refused."),
            ],
            new_text: Annotated[str, Field(description="Replacement text for the single matched occurrence.")],
        ) -> str:
            """Replace exactly one occurrence of old_text with new_text. Fails safely if old_text is missing or ambiguous."""
            return await _invoke(
                "edit_file",
                {"path": path, "old_text": old_text, "new_text": new_text},
                workspace.edit_file,
                path=path,
                old_text=old_text,
                new_text=new_text,
            )

        @mcp.tool(
            name="multi_edit",
            title="Apply multiple exact edits atomically",
            annotations=_annotations(read_only=False, destructive=True),
        )
        async def multi_edit(
            edits: Annotated[
                list[EditOperation],
                Field(
                    description=(
                        "Ordered list of {path, old_text, new_text} edits (1-100). All edits are "
                        "validated before any file is written; if one fails, no files change."
                    )
                ),
            ],
        ) -> str:
            """Apply several exact single-occurrence replacements across one or more files atomically."""
            edit_list = [
                edit.model_dump() if isinstance(edit, EditOperation) else dict(edit)
                for edit in edits
            ]
            return await _invoke(
                "multi_edit",
                {"edits": edit_list},
                workspace.multi_edit,
                edits=edit_list,
            )

        @mcp.tool(
            name="move_file",
            title="Move or rename a file",
            annotations=_annotations(read_only=False, destructive=True),
        )
        async def move_file(
            path: Annotated[str, Field(description="Existing file to move, relative to WORKSPACE_ROOT.")],
            destination: Annotated[str, Field(description="New file path, relative to WORKSPACE_ROOT.")],
            overwrite: Annotated[
                bool,
                Field(description="Replace an existing destination file when true."),
            ] = False,
            create_dirs: Annotated[
                bool,
                Field(description="Create missing destination parent directories when true."),
            ] = False,
        ) -> str:
            """Move or rename a regular file inside WORKSPACE_ROOT, refusing to overwrite unless overwrite=true."""
            return await _invoke(
                "move_file",
                {
                    "path": path,
                    "destination": destination,
                    "overwrite": overwrite,
                    "create_dirs": create_dirs,
                },
                workspace.move_file,
                path=path,
                destination=destination,
                overwrite=overwrite,
                create_dirs=create_dirs,
            )

        @mcp.tool(
            name="delete_file",
            title="Delete a file",
            annotations=_annotations(read_only=False, destructive=True),
        )
        async def delete_file(
            path: Annotated[str, Field(description="Regular file to delete, relative to WORKSPACE_ROOT.")],
        ) -> str:
            """Delete a regular file inside WORKSPACE_ROOT. Directories are refused; use run_command for those."""
            return await _invoke(
                "delete_file",
                {"path": path},
                workspace.delete_file,
                path=path,
            )

        @mcp.tool(
            name="write_file",
            title="Create or overwrite a file",
            annotations=_annotations(read_only=False, destructive=True),
        )
        async def write_file(
            path: Annotated[str, Field(description="Destination file path relative to WORKSPACE_ROOT.")],
            content: Annotated[str, Field(description="Full new UTF-8 text content of the file.")],
            create_dirs: Annotated[
                bool,
                Field(description="Create missing parent directories inside WORKSPACE_ROOT when true."),
            ] = False,
        ) -> str:
            """Create or atomically overwrite a file inside WORKSPACE_ROOT. Set create_dirs=true to create missing parents."""
            return await _invoke(
                "write_file",
                {"path": path, "content": content, "create_dirs": create_dirs},
                workspace.write_file,
                path=path,
                content=content,
                create_dirs=create_dirs,
            )

    # -- terminal -----------------------------------------------------------
    @mcp.tool(
        name="run_command",
        title="Run a workspace command",
        annotations=_annotations(
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=True,
        ),
    )
    async def run_command(
        command: Annotated[
            str,
            Field(description="Shell command to run inside WORKSPACE_ROOT. Catastrophic commands are blocked."),
        ],
        cwd: Annotated[
            str,
            Field(description="Working directory for the command, relative to WORKSPACE_ROOT (must exist)."),
        ] = ".",
        timeout_sec: Annotated[
            int,
            Field(description="Timeout in seconds (1-120; values above 120 are capped at 120)."),
        ] = 30,
    ) -> str:
        """Run a terminal command in WORKSPACE_ROOT and return exit_code plus truncated combined stdout/stderr."""
        return await _invoke(
            "run_command",
            {"command": command, "cwd": cwd, "timeout_sec": timeout_sec},
            workspace.run_command,
            command=command,
            cwd=cwd,
            timeout_sec=timeout_sec,
        )

    tool_handlers: dict[str, Callable[..., Any]] = {
        "list_files": list_files,
        "read_file": read_file,
        "search_code": search_code,
        "find_files": find_files,
        "git_status_and_diff": git_status_and_diff,
        "run_command": run_command,
    }
    if not settings.read_only:
        tool_handlers["edit_file"] = edit_file
        tool_handlers["multi_edit"] = multi_edit
        tool_handlers["move_file"] = move_file
        tool_handlers["delete_file"] = delete_file
        tool_handlers["write_file"] = write_file

    # -- batch execution ----------------------------------------------------
    @mcp.tool(
        name="batch_run",
        title="Run multiple tool calls in one request",
        annotations=_annotations(
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=True,
        ),
    )
    async def batch_run(
        calls: Annotated[
            list[BatchCall],
            Field(
                description=(
                    "Ordered tool calls to execute sequentially in one MCP request "
                    f"(1-{MAX_BATCH_CALLS} items). Each item is {{tool, args}}."
                )
            ),
        ],
        timeout_sec: Annotated[
            int,
            Field(
                description=(
                    "Overall batch deadline in seconds (1-90; default 60). Calls not started before "
                    "the deadline are returned as 'not run' so they can be submitted again."
                )
            ),
        ] = BATCH_TIMEOUT_DEFAULT_SEC,
    ) -> str:
        """Run several workspace tool calls in one request. Calls execute in order; errors are reported per item."""
        if not calls:
            raise ToolError("calls must contain at least one tool call.")
        if len(calls) > MAX_BATCH_CALLS:
            raise ToolError(
                f"Too many calls in one batch ({len(calls)}; max {MAX_BATCH_CALLS}). "
                "Split the work into smaller batches."
            )
        if isinstance(timeout_sec, bool):
            raise ToolError("timeout_sec must be an integer between 1 and 90.")
        try:
            batch_timeout = int(timeout_sec)
        except (TypeError, ValueError) as exc:
            raise ToolError("timeout_sec must be an integer between 1 and 90.") from exc
        if batch_timeout < 1:
            raise ToolError("timeout_sec must be at least 1 second.")
        batch_timeout = min(batch_timeout, BATCH_TIMEOUT_CAP_SEC)

        deadline = time.monotonic() + batch_timeout
        sections: list[str] = []
        ok_count = 0
        error_count = 0
        not_run: list[str] = []

        for index, call in enumerate(calls, 1):
            name = call.tool.strip()
            args = dict(call.args)
            handler = tool_handlers.get(name)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                not_run.extend(f"[{i}] {c.tool.strip() or '(empty)'}" for i, c in enumerate(calls[index - 1 :], index))
                break

            def _batch_error(message: str) -> None:
                nonlocal error_count
                error_count += 1
                audit_logger.record(
                    tool=name or "batch_run",
                    args=args,
                    exit_code=1,
                    duration_ms=0.0,
                    status="error",
                    error=message,
                )
                sections.append(f"## [{index}] {name or '(empty)'} — error\n{message}")

            if name == "batch_run":
                _batch_error("batch_run cannot be nested.")
                continue
            if handler is None:
                _batch_error(f"Unknown or unavailable tool {name!r}.")
                continue

            # Keep a single run_command from outliving the batch deadline.
            if name == "run_command":
                raw_timeout = args.get("timeout_sec", 30)
                if isinstance(raw_timeout, (int, float)) and not isinstance(raw_timeout, bool):
                    requested = int(raw_timeout)
                    remaining_int = max(1, int(remaining))
                    if requested >= 1 and requested > remaining_int:
                        args["timeout_sec"] = remaining_int

            try:
                result = await handler(**args)
            except ToolError as exc:
                # _invoke already audit logged this sub-call.
                error_count += 1
                sections.append(f"## [{index}] {name} — error\n{exc}")
                continue
            except TypeError as exc:
                _batch_error(f"Invalid arguments for {name}: {exc}")
                continue
            ok_count += 1
            sections.append(f"## [{index}] {name} — ok\n{result}")

        counts = f"{ok_count} ok, {error_count} error"
        if not_run:
            counts += f", {len(not_run)} not run"
        header = f"batch: {len(calls)} call(s) ({counts})"
        if not_run:
            sections.append(
                f"## not run (batch deadline of {batch_timeout}s reached)\n" + "\n".join(not_run)
            )
        return truncate_output("\n\n".join([header, *sections]), workspace.max_output_chars)

    # Unauthenticated local readiness endpoint (still behind Cloudflare Access at the edge).
    @mcp.custom_route(HEALTH_PATH, methods=["GET"])
    async def healthz(_request: Request) -> Response:
        return JSONResponse({"status": "ok", "workspace": str(settings.workspace_root)})

    return mcp


def create_app(
    settings: Settings,
    *,
    verifier: AccessJWTVerifier | None = None,
    insecure_local_dev: bool = False,
    audit: AuditLogger | None = None,
    engine: WorkspaceTools | None = None,
) -> Starlette:
    """Build the complete ASGI app: MCP Streamable HTTP + /healthz + Access JWT middleware."""
    audit_logger = audit or AuditLogger(settings.audit_log_path)
    mcp = build_mcp_server(settings, audit=audit_logger, engine=engine)

    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=build_allowed_hosts(settings),
    )
    app = mcp.streamable_http_app(
        streamable_http_path=MCP_PATH,
        stateless_http=True,
        transport_security=transport_security,
        host=BIND_HOST,
    )

    if insecure_local_dev:
        logger.warning(
            "INSECURE LOCAL DEV MODE: Cloudflare Access JWT verification is DISABLED; "
            "listening on %s:%s only. Never expose this listener through a tunnel.",
            BIND_HOST,
            settings.local_port,
        )
    else:
        access_verifier = verifier or AccessJWTVerifier(
            team_domain=settings.cf_team_domain,
            audience=settings.cf_access_aud,
            allowed_email=settings.allowed_email,
        )
        app.add_middleware(AccessJWTMiddleware, verifier=access_verifier)
    return app
