"""Tests for workspace confinement, sensitive paths, file tools, read-only mode, and git."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

import local_gemini_mcp.workspace as workspace_module
from local_gemini_mcp.audit import AuditLogger, sanitize_args
from local_gemini_mcp.server import build_mcp_server
from local_gemini_mcp.workspace import WorkspaceTools


def _run_git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        },
    )


# ---------------------------------------------------------------------------
# 1. Traversal, symlink escapes, sensitive files, and DENY_GLOBS
# ---------------------------------------------------------------------------


def test_path_traversal_and_outside_absolute_paths_blocked(make_settings, workspace_root, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("top secret outside\n")
    (workspace_root / "inside.txt").write_text("hello\n")
    tools = WorkspaceTools(make_settings())

    for bad_path in [
        "../outside.txt",
        str(outside),
        "sub/../../outside.txt",
        "/etc/hosts",
        "~/Library/Preferences/anything",
    ]:
        with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
            tools.read_file(bad_path)

    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.list_files("..")
    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.search_code("secret", path="..")
    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.write_file("../pwned.txt", "nope")
    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.edit_file("../outside.txt", "top", "bottom")
    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.run_command("pwd", cwd="..")

    assert not (tmp_path / "pwned.txt").exists()
    assert "hello" in tools.read_file("inside.txt")
    # Absolute paths that really are inside the workspace are fine.
    assert "hello" in tools.read_file(str(workspace_root / "inside.txt"))
    assert "inside.txt" in tools.list_files(str(workspace_root))


def test_symlink_file_dir_and_dotenv_aliases_blocked(make_settings, workspace_root, tmp_path):
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "secret.txt").write_text("OUTSIDE_SECRET\n")
    (workspace_root / "inside.txt").write_text("inside only\n")

    (workspace_root / "escape.txt").symlink_to(outside_dir / "secret.txt")
    (workspace_root / "escape_dir").symlink_to(outside_dir)
    (workspace_root / "harmless_alias.txt").symlink_to(workspace_root / ".env")
    (workspace_root / ".env").write_text("API_KEY=SHOULD_NOT_LEAK\n")

    tools = WorkspaceTools(make_settings())
    for bad_path in ["escape.txt", "escape_dir/secret.txt", str(workspace_root / "escape.txt")]:
        with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
            tools.read_file(bad_path)

    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.write_file("escape.txt", "overwrite outside")
    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.write_file("escape_dir/new.txt", "created outside", create_dirs=True)
    assert not (outside_dir / "new.txt").exists()
    assert (outside_dir / "secret.txt").read_text() == "OUTSIDE_SECRET\n"

    # A symlink with an innocent target but secret-looking lexical name is denied
    # too, and a symlink pointing at .env is denied after resolution.
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.read_file("harmless_alias.txt")
    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.search_code("OUTSIDE_SECRET", path="escape_dir")


def test_sensitive_files_are_blocked_and_hidden_from_listing_and_search(make_settings, workspace_root):
    sensitive = {
        ".env": "SECRET_ENV_VALUE\n",
        ".env.local": "SECRET_ENV_LOCAL\n",
        "certs/server.pem": "SECRET_PEM\n",
        "certs/tls.key": "SECRET_KEY\n",
        ".git/config": "SECRET_GIT_CONFIG\n",
        ".ssh/id_rsa": "SECRET_SSH_KEY\n",
        "sub/.env": "SECRET_SUB_ENV\n",
    }
    for rel, content in sensitive.items():
        path = workspace_root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    (workspace_root / "ok.txt").write_text("visible SECRET_PUBLIC_OK\n")
    (workspace_root / ".gitignore").write_text("# ignore file itself is hidden\n")
    (workspace_root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")

    tools = WorkspaceTools(make_settings())

    for rel in sensitive:
        with pytest.raises(ToolError, match="sensitive-file policy"):
            tools.read_file(rel)
    for rel in [".env", "sub/.env", "new.key", "nested/.env.production"]:
        with pytest.raises(ToolError, match="sensitive-file policy"):
            tools.write_file(rel, "overwrite attempt")
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.edit_file("certs/server.pem", "SECRET_PEM", "changed")

    listing = tools.list_files(".", max_depth=5, include_hidden=True)
    for forbidden in [".env", ".env.local", "server.pem", "tls.key", ".git/config", ".ssh/id_rsa", "sub/.env"]:
        assert forbidden not in listing.splitlines()
    assert "ok.txt" in listing.splitlines()
    assert ".gitignore" in listing.splitlines()  # hidden but not sensitive

    # Search (ripgrep path) must not leak content from sensitive files.
    results = tools.search_code("SECRET_", max_results=100)
    for marker in ["SECRET_ENV_VALUE", "SECRET_ENV_LOCAL", "SECRET_PEM", "SECRET_KEY", "SECRET_GIT_CONFIG", "SECRET_SSH_KEY", "SECRET_SUB_ENV"]:
        assert marker not in results
    assert "ok.txt:" in results


def test_deny_globs_env_extends_defaults(make_settings, workspace_root):
    (workspace_root / ".env").write_text("DEFAULT_SECRET=1\n")
    (workspace_root / "secrets").mkdir()
    (workspace_root / "secrets" / "notes.txt").write_text("denied by custom glob\n")
    (workspace_root / "api.token").write_text("denied token\n")
    (workspace_root / "normal.txt").write_text("allowed\n")

    tools = WorkspaceTools(make_settings(DENY_GLOBS="secrets/*.txt, *.token"))
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.read_file("secrets/notes.txt")
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.read_file("api.token")
    # Extending DENY_GLOBS never disables the built-in .env protection.
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.read_file(".env")
    assert "allowed" in tools.read_file("normal.txt")
    listing = tools.list_files(".", max_depth=2, include_hidden=True)
    assert "secrets/notes.txt" not in listing.splitlines()
    assert "api.token" not in listing.splitlines()
    assert "normal.txt" in listing.splitlines()


# ---------------------------------------------------------------------------
# 2. list_files / read_file / search_code / git
# ---------------------------------------------------------------------------


def _make_listing_fixture(workspace_root: Path) -> None:
    (workspace_root / ".gitignore").write_text("*.log\nignored_dir/\n!keep.log\n")
    (workspace_root / "visible.py").write_text("print('visible')\n")
    (workspace_root / "ignored.log").write_text("ignored\n")
    (workspace_root / "keep.log").write_text("kept by negation\n")
    (workspace_root / "ignored_dir").mkdir()
    (workspace_root / "ignored_dir" / "x.py").write_text("ignored dir file\n")
    (workspace_root / "sub").mkdir()
    (workspace_root / "sub" / "nested.py").write_text("nested\n")
    (workspace_root / "sub" / "deep").mkdir()
    (workspace_root / "sub" / "deep" / "deeper.py").write_text("deeper\n")
    (workspace_root / ".hidden.py").write_text("hidden\n")
    (workspace_root / ".hidden_dir").mkdir()
    (workspace_root / ".hidden_dir" / "h.py").write_text("hidden dir\n")
    (workspace_root / ".env").write_text("SECRET=1\n")


def test_list_files_depth_gitignore_hidden_and_fallback(make_settings, workspace_root, monkeypatch):
    _make_listing_fixture(workspace_root)
    tools = WorkspaceTools(make_settings())

    with_rg = tools.list_files(".", max_depth=3).splitlines()
    assert "visible.py" in with_rg
    assert "keep.log" in with_rg  # negation in .gitignore
    assert "ignored.log" not in with_rg
    assert "ignored_dir/x.py" not in with_rg
    assert "sub/nested.py" in with_rg
    assert "sub/deep/deeper.py" in with_rg
    assert ".hidden.py" not in with_rg
    assert ".hidden_dir/h.py" not in with_rg
    assert ".gitignore" not in with_rg
    assert ".env" not in with_rg
    assert with_rg == sorted(with_rg)

    depth_two = tools.list_files(".", max_depth=2).splitlines()
    assert "sub/nested.py" in depth_two
    assert "sub/deep/deeper.py" not in depth_two

    hidden = tools.list_files(".", max_depth=3, include_hidden=True).splitlines()
    assert ".hidden.py" in hidden
    assert ".hidden_dir/h.py" in hidden
    assert ".gitignore" in hidden
    assert ".env" not in hidden

    sub = tools.list_files("sub", max_depth=1).splitlines()
    assert sub == ["sub/nested.py"]

    # Force the Python fallback and compare results.
    original_which = workspace_module.shutil.which
    monkeypatch.setattr(
        workspace_module.shutil,
        "which",
        lambda name: None if name == "rg" else original_which(name),
    )
    assert tools.list_files(".", max_depth=3).splitlines() == with_rg
    assert tools.list_files(".", max_depth=2).splitlines() == depth_two
    assert tools.list_files(".", max_depth=3, include_hidden=True).splitlines() == hidden
    assert tools.list_files("sub", max_depth=1).splitlines() == sub


def test_read_file_numbering_ranges_binary_and_truncation(make_settings, workspace_root):
    (workspace_root / "lines.txt").write_text("".join(f"line {i}\n" for i in range(1, 11)))
    (workspace_root / "binary.bin").write_bytes(b"\x00\x01\x02hello")
    tools = WorkspaceTools(make_settings())

    full = tools.read_file("lines.txt")
    assert "lines.txt: 10 lines total (showing 1-10)" in full
    assert "   1 | line 1" in full
    assert "  10 | line 10" in full

    excerpt = tools.read_file("lines.txt", start_line=3, end_line=4)
    assert "10 lines total (showing 3-4)" in excerpt
    assert "line 3" in excerpt and "line 4" in excerpt
    assert "line 2" not in excerpt and "line 5" not in excerpt

    assert "beyond end of file" in tools.read_file("lines.txt", start_line=99)
    with pytest.raises(ToolError, match="Binary file"):
        tools.read_file("binary.bin")
    with pytest.raises(ToolError, match="directory"):
        tools.read_file(".")
    with pytest.raises(ToolError, match="start_line"):
        tools.read_file("lines.txt", start_line=0)
    with pytest.raises(ToolError, match="end_line"):
        tools.read_file("lines.txt", start_line=5, end_line=2)

    (workspace_root / "many.txt").write_text("".join(f"row {i}\n" for i in range(1, 701)))
    many = tools.read_file("many.txt", start_line=1, end_line=700)
    assert "700 lines total" in many
    assert "range capped at 500 lines per call" in many
    assert "row 500" in many
    assert "row 501" not in many

    small = WorkspaceTools(make_settings(MAX_OUTPUT_CHARS="300"))
    truncated = small.read_file("many.txt", start_line=1, end_line=500)
    assert "[truncated:" in truncated
    assert "700 lines total" in truncated


def test_search_code_formatting_globs_limits_and_fallback(make_settings, workspace_root, monkeypatch):
    (workspace_root / "a.py").write_text("def foo():\n    return 'needle'\n")
    (workspace_root / "sub").mkdir()
    (workspace_root / "sub" / "b.py").write_text("x = 'needle here'\n")
    (workspace_root / "c.txt").write_text("needle in text\n")
    (workspace_root / "ignored.log").write_text("needle ignored\n")
    (workspace_root / ".gitignore").write_text("*.log\n")
    (workspace_root / ".env").write_text("needle=SECRET_SHOULD_NOT_MATCH\n")
    tools = WorkspaceTools(make_settings())

    results = tools.search_code("needle")
    lines = results.splitlines()
    assert "a.py:2:    return 'needle'" in lines
    assert "sub/b.py:1:x = 'needle here'" in lines
    assert "c.txt:1:needle in text" in lines
    assert not any("ignored.log" in line for line in lines)
    assert not any(".env" in line for line in lines)

    py_only = tools.search_code("needle", glob="*.py")
    assert "a.py:2:" in py_only and "sub/b.py:1:" in py_only
    assert "c.txt" not in py_only

    limited = tools.search_code("needle", max_results=1)
    assert len([line for line in limited.splitlines() if ":needle" in line or "needle" in line and ".py:" in line or "c.txt:1:" in line]) == 1
    assert "results limited to max_results=1" in limited

    with pytest.raises(ToolError, match="Invalid regular expression|Search failed"):
        tools.search_code("(unclosed")
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.search_code("needle", path=".env")
    with pytest.raises(ToolError, match="non-empty"):
        tools.search_code("")

    # Long lines are bounded with a preview marker.
    (workspace_root / "long.txt").write_text("needle " + "x" * 2000 + "\n")
    long_result = tools.search_code("needle", path="long.txt")
    assert "long.txt:1:needle " in long_result
    assert len(long_result.splitlines()[0]) < 700

    # Force Python fallback; same essential results and filters.
    original_which = workspace_module.shutil.which
    monkeypatch.setattr(
        workspace_module.shutil,
        "which",
        lambda name: None if name == "rg" else original_which(name),
    )
    fallback = tools.search_code("needle")
    fallback_lines = fallback.splitlines()
    assert "a.py:2:    return 'needle'" in fallback_lines
    assert "sub/b.py:1:x = 'needle here'" in fallback_lines
    assert "c.txt:1:needle in text" in fallback_lines
    assert not any("ignored.log" in line or ".env" in line for line in fallback_lines)
    py_fallback = tools.search_code("needle", glob="*.py")
    assert "c.txt" not in py_fallback and "a.py:2:" in py_fallback and "sub/b.py:1:" in py_fallback
    with pytest.raises(ToolError, match="Invalid regular expression"):
        tools.search_code("(unclosed")


def test_git_status_and_diff_staged_unstaged_path_and_bounds(make_settings, workspace_root):
    _run_git(workspace_root, "init", "-q")
    tracked = workspace_root / "tracked.txt"
    tracked.write_text("one\ntwo\n")
    _run_git(workspace_root, "add", "tracked.txt")
    _run_git(workspace_root, "commit", "-qm", "initial")

    tracked.write_text("one\ntwo\nthree unstaged\n")
    staged = workspace_root / "staged.txt"
    staged.write_text("staged content\n")
    _run_git(workspace_root, "add", "staged.txt")
    (workspace_root / "untracked.txt").write_text("untracked\n")

    tools = WorkspaceTools(make_settings())
    unstaged = tools.git_status_and_diff()
    assert "## git status --short --branch" in unstaged
    assert "tracked.txt" in unstaged and "staged.txt" in unstaged and "untracked.txt" in unstaged
    assert "+three unstaged" in unstaged
    assert "+staged content" not in unstaged
    assert "## git diff (unstaged)" in unstaged

    staged_out = tools.git_status_and_diff(staged=True)
    assert "## git diff (staged)" in staged_out
    assert "+staged content" in staged_out
    assert "+three unstaged" not in staged_out

    only_staged = tools.git_status_and_diff(staged=True, path="staged.txt")
    assert "+staged content" in only_staged
    assert "tracked.txt" not in only_staged.split("## git diff")[1]

    assert "no staged changes" in tools.git_status_and_diff(staged=True, path="tracked.txt")
    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.git_status_and_diff(path="../outside")

    bounded = WorkspaceTools(make_settings(MAX_OUTPUT_CHARS="700"))
    (workspace_root / "big.txt").write_text("".join(f"line {i}\n" for i in range(100)))
    _run_git(workspace_root, "add", "big.txt")
    out = bounded.git_status_and_diff(staged=True, path="big.txt")
    assert "[truncated:" in out
    assert len(out) < 900


def test_git_status_rejects_non_repo(make_settings, workspace_root):
    tools = WorkspaceTools(make_settings())
    with pytest.raises(ToolError, match="not inside a Git work tree"):
        tools.git_status_and_diff()


# ---------------------------------------------------------------------------
# 3. edit_file / write_file / READ_ONLY
# ---------------------------------------------------------------------------


def test_edit_file_requires_exactly_one_match(make_settings, workspace_root):
    target = workspace_root / "code.py"
    target.write_text("alpha\nbeta\nalpha\n")
    os.chmod(target, 0o640)
    tools = WorkspaceTools(make_settings())

    with pytest.raises(ToolError, match="not found"):
        tools.edit_file("code.py", "missing", "x")
    assert target.read_text() == "alpha\nbeta\nalpha\n"

    with pytest.raises(ToolError, match="matches 2 times.*ambiguous"):
        tools.edit_file("code.py", "alpha", "gamma")
    assert target.read_text() == "alpha\nbeta\nalpha\n"

    result = tools.edit_file("code.py", "beta", "beta-updated")
    assert "Edited code.py" in result
    assert target.read_text() == "alpha\nbeta-updated\nalpha\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o640

    # Multi-line exact edits work and still enforce single-match.
    tools.edit_file("code.py", "alpha\nbeta-updated", "ALPHA\nBETA")
    assert target.read_text() == "ALPHA\nBETA\nalpha\n"
    with pytest.raises(ToolError, match="non-empty"):
        tools.edit_file("code.py", "", "x")
    # No temp files left behind.
    assert not list(workspace_root.glob(".*.tmp"))


def test_write_file_create_dirs_overwrite_and_policy(make_settings, workspace_root):
    tools = WorkspaceTools(make_settings())
    with pytest.raises(ToolError, match="Parent directory does not exist"):
        tools.write_file("newdir/sub/file.txt", "hello")

    message = tools.write_file("newdir/sub/file.txt", "hello\n", create_dirs=True)
    assert "Wrote newdir/sub/file.txt" in message
    assert (workspace_root / "newdir" / "sub" / "file.txt").read_text() == "hello\n"
    assert not (workspace_root / "newdir" / "sub" / "file.txt").is_symlink()

    overwrite = tools.write_file("newdir/sub/file.txt", "second\n")
    assert "Overwrote newdir/sub/file.txt" in overwrite
    assert (workspace_root / "newdir" / "sub" / "file.txt").read_text() == "second\n"
    assert not list((workspace_root / "newdir" / "sub").glob(".*.tmp"))

    with pytest.raises(ToolError, match="directory"):
        tools.write_file("newdir", "cannot overwrite directory")
    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.write_file("../escape.txt", "nope", create_dirs=True)
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.write_file(".env", "TOKEN=1")


def test_read_only_mode_enforced_in_engine_and_tool_list(make_settings, workspace_root):
    target = workspace_root / "existing.txt"
    target.write_text("original\n")
    audit_path = workspace_root.parent / "logs" / "audit-readonly.jsonl"
    read_only_settings = make_settings(READ_ONLY_DEFAULT="true", AUDIT_LOG_PATH=str(audit_path))
    assert read_only_settings.read_only is True
    tools = WorkspaceTools(read_only_settings)

    with pytest.raises(ToolError, match="read-only mode"):
        tools.edit_file("existing.txt", "original", "changed")
    with pytest.raises(ToolError, match="read-only mode"):
        tools.write_file("new.txt", "new")
    assert target.read_text() == "original\n"
    assert not (workspace_root / "new.txt").exists()

    audit = AuditLogger(audit_path, mirror_to_stderr=False)
    mcp = build_mcp_server(read_only_settings, audit=audit)
    names = [tool.name for tool in asyncio.run(mcp.list_tools())]
    assert names == [
        "list_files",
        "read_file",
        "search_code",
        "find_files",
        "git_status_and_diff",
        "run_command",
        "batch_run",
    ]
    assert not {"edit_file", "write_file", "multi_edit", "move_file", "delete_file"} & set(names)

    async def call_missing():
        with pytest.raises(ToolError):
            await mcp.call_tool("edit_file", {"path": "existing.txt", "old_text": "original", "new_text": "x"})
        with pytest.raises(ToolError):
            await mcp.call_tool("write_file", {"path": "new.txt", "content": "x"})

    asyncio.run(call_missing())
    assert target.read_text() == "original\n"
    audit.close()

    # Explicit READ_ONLY=false overrides READ_ONLY_DEFAULT=true.
    override = make_settings(READ_ONLY_DEFAULT="true", READ_ONLY="false")
    assert override.read_only is False
    writable_tools = WorkspaceTools(override)
    assert "Edited" in writable_tools.edit_file("existing.txt", "original", "changed")
    assert target.read_text() == "changed\n"

    # Explicit READ_ONLY=true overrides a false default.
    forced = make_settings(READ_ONLY_DEFAULT="false", READ_ONLY="true")
    assert forced.read_only is True

    audit2 = AuditLogger(audit_path, mirror_to_stderr=False)
    writable_mcp = build_mcp_server(override, audit=audit2)
    names = [tool.name for tool in asyncio.run(writable_mcp.list_tools())]
    assert "edit_file" in names and "write_file" in names
    audit2.close()


# ---------------------------------------------------------------------------
# 4. Audit log sanitization / shape
# ---------------------------------------------------------------------------


def test_audit_log_records_tool_calls_without_secrets(make_settings, workspace_root, tmp_path, capsys):
    audit_path = tmp_path / "audit" / "audit.jsonl"
    settings = make_settings(AUDIT_LOG_PATH=str(audit_path))
    audit = AuditLogger(audit_path, mirror_to_stderr=True)
    mcp = build_mcp_server(settings, audit=audit)

    secret_content = "SUPER_SECRET_FILE_CONTENT_123"
    asyncio.run(mcp.call_tool("write_file", {"path": "note.txt", "content": secret_content}))
    with pytest.raises(ToolError):
        asyncio.run(mcp.call_tool("read_file", {"path": "../escape.txt"}))

    assert (workspace_root / "note.txt").read_text() == secret_content
    lines = audit_path.read_text().splitlines()
    assert len(lines) == 2
    first, second = [json.loads(line) for line in lines]

    for record in (first, second):
        assert record["event"] == "tool_call"
        assert record["timestamp"].endswith("Z")
        assert isinstance(record["duration_ms"], (int, float)) and record["duration_ms"] >= 0
    assert first["tool"] == "write_file"
    assert first["args"] == {
        "path": "note.txt",
        "content": f"<redacted: {len(secret_content)} chars>",
        "create_dirs": False,
    }
    assert first["exit_code"] == 0 and first["status"] == "ok"
    assert second["tool"] == "read_file"
    assert second["exit_code"] == 1 and second["status"] == "error"
    assert "outside WORKSPACE_ROOT" in second["error"]

    raw_log = audit_path.read_text()
    assert secret_content not in raw_log
    assert "cf-access-jwt" not in raw_log.lower()

    err = capsys.readouterr().err
    assert '"event":"tool_call"' in err
    assert secret_content not in err
    audit.close()


def test_audit_sanitizer_redacts_jwts_and_credentials():
    jwt_like = "eyJhbGciOiJSUzI1NiJ9.eyJlbWFpbCI6ImhAbS5jb20ifQ.c2lnbmF0dXJlX2hlcmU"
    safe = sanitize_args(
        {
            "command": f"curl -H 'Authorization: Bearer topsecret' https://x --token abc123 --secret=xyz {jwt_like}",
            "query": "postgres://user:password@example.com/db",
            "token": "do-not-log",
            "old_text": "a" * 50,
            "path": "src/app.py",
            "max_depth": 3,
        }
    )
    assert safe["token"] == "<redacted>"
    assert safe["old_text"] == "<redacted: 50 chars>"
    assert safe["path"] == "src/app.py"
    assert safe["max_depth"] == 3
    rendered = json.dumps(safe)
    for leaked in ["topsecret", "abc123", "xyz", jwt_like, "password", "do-not-log"]:
        assert leaked not in rendered
    assert "[REDACTED" in safe["command"]
    assert "[REDACTED]@example.com" in safe["query"] or "postgres://[REDACTED]@example.com/db" in safe["query"]

    nested = sanitize_args(
        {
            "calls": [
                {"tool": "write_file", "args": {"path": "a.txt", "content": "SECRET_BODY"}},
                {"tool": "read_file", "args": {"path": "a.txt", "token": "tok-123"}},
            ]
        }
    )
    nested_rendered = json.dumps(nested)
    assert "SECRET_BODY" not in nested_rendered
    assert "tok-123" not in nested_rendered
    assert nested["calls"][0]["args"]["content"] == "<redacted: 11 chars>"
    assert nested["calls"][1]["args"]["token"] == "<redacted>"


def test_batch_run_executes_in_order_reports_errors_and_audits(make_settings, workspace_root, tmp_path):
    (workspace_root / "one.txt").write_text("alpha\n")
    (workspace_root / "two.txt").write_text("beta\n")
    audit_path = tmp_path / "logs" / "batch-audit.jsonl"
    settings = make_settings(AUDIT_LOG_PATH=str(audit_path))
    audit = AuditLogger(audit_path, mirror_to_stderr=False)
    mcp = build_mcp_server(settings, audit=audit)

    result = asyncio.run(
        mcp.call_tool(
            "batch_run",
            {
                "calls": [
                    {"tool": "read_file", "args": {"path": "one.txt"}},
                    {"tool": "write_file", "args": {"path": "three.txt", "content": "gamma\n"}},
                    {"tool": "multi_edit", "args": {"edits": [{"path": "two.txt", "old_text": "beta", "new_text": "BETA"}]}},
                    {"tool": "find_files", "args": {"pattern": "*.txt"}},
                    {"tool": "read_file", "args": {"path": "missing.txt"}},
                    {"tool": "run_command", "args": {"command": "cat three.txt"}},
                    {"tool": "batch_run", "args": {"calls": []}},
                    {"tool": "nope", "args": {}},
                ]
            },
        )
    )
    text = result if isinstance(result, str) else str(result)
    assert "batch: 8 call(s) (5 ok, 3 error)" in text
    assert "one.txt: 1 lines total" in text
    assert "Wrote three.txt" in text
    assert "Edited 1 file(s) with 1 replacement(s)" in text
    assert "File not found" in text
    assert "gamma" in text
    assert (workspace_root / "two.txt").read_text() == "BETA\n"
    assert "batch_run cannot be nested" in text
    assert "Unknown or unavailable tool 'nope'" in text
    assert (workspace_root / "three.txt").read_text() == "gamma\n"

    audit.close()
    records = [json.loads(line) for line in audit_path.read_text().splitlines()]
    assert [r["tool"] for r in records] == [
        "read_file",
        "write_file",
        "multi_edit",
        "find_files",
        "read_file",
        "run_command",
        "batch_run",
        "nope",
    ]
    assert records[4]["status"] == "error"
    assert records[5]["exit_code"] == 0

    # Empty and oversized batches are rejected at the tool boundary.
    with pytest.raises(ToolError, match="at least one"):
        asyncio.run(mcp.call_tool("batch_run", {"calls": []}))
    too_many = [{"tool": "list_files", "args": {}} for _ in range(26)]
    with pytest.raises(ToolError, match="Too many calls"):
        asyncio.run(mcp.call_tool("batch_run", {"calls": too_many}))
    with pytest.raises(ToolError, match="timeout_sec"):
        asyncio.run(mcp.call_tool("batch_run", {"calls": [{"tool": "list_files", "args": {}}], "timeout_sec": 0}))


def test_batch_run_deadline_clamps_run_command_and_skips_remaining(make_settings, workspace_root, tmp_path):
    audit_path = tmp_path / "logs" / "batch-deadline.jsonl"
    settings = make_settings(AUDIT_LOG_PATH=str(audit_path))
    audit = AuditLogger(audit_path, mirror_to_stderr=False)
    mcp = build_mcp_server(settings, audit=audit)

    result = asyncio.run(
        mcp.call_tool(
            "batch_run",
            {
                "calls": [
                    {"tool": "run_command", "args": {"command": "sleep 3; echo late", "timeout_sec": 30}},
                    {"tool": "write_file", "args": {"path": "should-not-exist.txt", "content": "x"}},
                ],
                "timeout_sec": 1,
            },
        )
    )
    text = result if isinstance(result, str) else str(result)
    assert "batch: 2 call(s) (1 ok, 0 error, 1 not run)" in text
    assert "timed_out: true" in text
    assert "not run (batch deadline of 1s reached)" in text
    assert "[2] write_file" in text
    assert not (workspace_root / "should-not-exist.txt").exists()

    audit.close()
    records = [json.loads(line) for line in audit_path.read_text().splitlines()]
    assert [r["tool"] for r in records] == ["run_command"]
    assert records[0]["status"] == "nonzero_exit"
    assert records[0]["args"]["timeout_sec"] == 1


def test_multi_edit_atomic_cross_file_and_noop(make_settings, workspace_root):
    a = workspace_root / "a.py"
    b = workspace_root / "b.py"
    a.write_text("one\ntwo\nthree\n")
    b.write_text("alpha\nalpha\n")
    tools = WorkspaceTools(make_settings())

    # All edits validate before any file is written: a later failure leaves a.py untouched.
    with pytest.raises(ToolError, match="matches 2 times"):
        tools.multi_edit(
            [
                {"path": "a.py", "old_text": "one", "new_text": "ONE"},
                {"path": "b.py", "old_text": "alpha", "new_text": "ALPHA"},
            ]
        )
    assert a.read_text() == "one\ntwo\nthree\n"
    assert b.read_text() == "alpha\nalpha\n"

    with pytest.raises(ToolError, match="not found"):
        tools.multi_edit(
            [
                {"path": "a.py", "old_text": "two", "new_text": "TWO"},
                {"path": "b.py", "old_text": "missing", "new_text": "x"},
            ]
        )
    assert a.read_text() == "one\ntwo\nthree\n"

    result = tools.multi_edit(
        [
            {"path": "a.py", "old_text": "one", "new_text": "ONE"},
            {"path": "a.py", "old_text": "three", "new_text": "THREE"},
            {"path": "b.py", "old_text": "alpha\nalpha", "new_text": "beta"},
        ]
    )
    assert "Edited 2 file(s) with 3 replacement(s)" in result
    assert a.read_text() == "ONE\ntwo\nTHREE\n"
    assert b.read_text() == "beta\n"
    assert not list(workspace_root.glob(".*.tmp"))

    noop = tools.multi_edit([{"path": "a.py", "old_text": "two", "new_text": "two"}])
    assert "No changes made" in noop
    with pytest.raises(ToolError, match="non-empty"):
        tools.multi_edit([])
    with pytest.raises(ToolError, match="old_text must be a non-empty"):
        tools.multi_edit([{"path": "a.py", "old_text": "", "new_text": "x"}])
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.multi_edit([{"path": ".env", "old_text": "x", "new_text": "y"}])


def test_move_and_delete_file_policy(make_settings, workspace_root):
    src = workspace_root / "src.txt"
    dest = workspace_root / "nested" / "dest.txt"
    src.write_text("content\n")
    (workspace_root / ".env").write_text("SECRET=1\n")
    tools = WorkspaceTools(make_settings())

    with pytest.raises(ToolError, match="Parent directory does not exist"):
        tools.move_file("src.txt", "nested/dest.txt")
    moved = tools.move_file("src.txt", "nested/dest.txt", create_dirs=True)
    assert "Moved src.txt -> nested/dest.txt" in moved
    assert not src.exists()
    assert dest.read_text() == "content\n"

    other = workspace_root / "other.txt"
    other.write_text("other\n")
    with pytest.raises(ToolError, match="already exists"):
        tools.move_file("other.txt", "nested/dest.txt")
    assert other.read_text() == "other\n"
    tools.move_file("other.txt", "nested/dest.txt", overwrite=True)
    assert dest.read_text() == "other\n"
    assert not other.exists()

    (workspace_root / "dir").mkdir()
    with pytest.raises(ToolError, match="not directories"):
        tools.move_file("dir", "dir2")
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.move_file(".env", "moved.env")
    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.move_file("nested/dest.txt", "../escape.txt")

    deleted = tools.delete_file("nested/dest.txt")
    assert "Deleted nested/dest.txt" in deleted
    assert not dest.exists()
    with pytest.raises(ToolError, match="not found"):
        tools.delete_file("nested/dest.txt")
    with pytest.raises(ToolError, match="is a directory"):
        tools.delete_file("dir")
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.delete_file(".env")
    with pytest.raises(ToolError, match="outside WORKSPACE_ROOT"):
        tools.delete_file("../escape.txt")
    assert (workspace_root / ".env").exists()

    ro = WorkspaceTools(make_settings(READ_ONLY_DEFAULT="true"))
    with pytest.raises(ToolError, match="read-only mode"):
        ro.move_file("dir", "dir2")
    with pytest.raises(ToolError, match="read-only mode"):
        ro.delete_file("nested/dest.txt")
    with pytest.raises(ToolError, match="read-only mode"):
        ro.multi_edit([{"path": "x", "old_text": "a", "new_text": "b"}])


def test_find_files_globs_gitignore_hidden_and_limits(make_settings, workspace_root):
    (workspace_root / "a.py").write_text("x\n")
    (workspace_root / "readme.md").write_text("x\n")
    (workspace_root / "ignored.log").write_text("x\n")
    (workspace_root / ".gitignore").write_text("*.log\n")
    (workspace_root / ".env").write_text("SECRET=1\n")
    (workspace_root / ".hidden.py").write_text("x\n")
    (workspace_root / "sub").mkdir()
    (workspace_root / "sub" / "b.py").write_text("x\n")
    (workspace_root / "sub" / "deep").mkdir()
    (workspace_root / "sub" / "deep" / "c.ts").write_text("x\n")
    tools = WorkspaceTools(make_settings())

    py = tools.find_files("*.py").splitlines()
    assert py == ["a.py", "sub/b.py"]
    assert tools.find_files("**/*.py").splitlines() == ["a.py", "sub/b.py"]
    assert tools.find_files("*.ts").splitlines() == ["sub/deep/c.ts"]
    assert tools.find_files("sub/*.py").splitlines() == ["sub/b.py"]
    assert tools.find_files("*.py", path="sub").splitlines() == ["sub/b.py"]
    assert tools.find_files("*.py", include_hidden=True).splitlines() == [".hidden.py", "a.py", "sub/b.py"]
    assert "ignored.log" not in tools.find_files("*.log")
    assert ".env" not in tools.find_files("*")
    assert "no files matched" in tools.find_files("*.rs")
    assert tools.find_files("a.py", path="a.py") == "a.py"
    assert "no files matched" in tools.find_files("a.py", path="sub/b.py")

    limited = tools.find_files("*.py", max_results=1)
    assert limited.splitlines()[0] == "a.py"
    assert "results limited to max_results=1" in limited
    with pytest.raises(ToolError, match="non-empty"):
        tools.find_files("")
    with pytest.raises(ToolError, match="max_results"):
        tools.find_files("*.py", max_results=0)
    with pytest.raises(ToolError, match="not found"):
        tools.find_files("*.py", path="missing")
    with pytest.raises(ToolError, match="sensitive-file policy"):
        tools.find_files("*", path=".env")
