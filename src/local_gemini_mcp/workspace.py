"""Workspace-scoped tool implementations (read, search, edit, git, command)."""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator, Sequence

from mcp.server.mcpserver.exceptions import ToolError
from pathspec import PathSpec

from .commands import CommandPolicy, CommandResult, capture_argv
from .config import Settings
from .security import SecurityError, WorkspacePolicy, truncate_output

MAX_READ_LINES = 500
MAX_LIST_DEPTH = 10
MAX_SEARCH_RESULTS = 200
MAX_EDIT_BYTES = 5 * 1024 * 1024
MAX_SEARCH_LINE_CHARS = 500
MAX_LIST_FILES_HARD = 5000
MAX_RAW_SEARCH_LINES = 50_000
MAX_FIND_RESULTS = 200
MAX_MULTI_EDITS = 100


@dataclass
class _WalkItem:
    abs_path: Path
    rel: str


def _load_ignore_rules(directory: Path, active: list[tuple[Path, PathSpec]]) -> list[tuple[Path, PathSpec]]:
    gitignore = directory / ".gitignore"
    try:
        if not gitignore.is_file():
            return active
        lines = gitignore.read_text(encoding="utf-8", errors="replace").splitlines()
        spec = PathSpec.from_lines("gitignore", lines)
        if spec.patterns:
            return [*active, (directory, spec)]
    except (OSError, ValueError):
        return active
    return active


def _is_ignored(path_abs: Path, is_dir: bool, rules: Sequence[tuple[Path, PathSpec]]) -> bool:
    """Apply nested .gitignore rules, deepest file first (last match wins)."""
    for base, spec in reversed(rules):
        try:
            rel = path_abs.relative_to(base).as_posix()
        except ValueError:
            continue
        if is_dir:
            rel += "/"
        try:
            result = spec.check_file(rel)
        except (ValueError, TypeError):
            continue
        if result.include is True:
            return True
        if result.include is False:
            return False
    return False


def _walk_files(
    start_dir: Path,
    *,
    workspace_root: Path,
    policy: WorkspacePolicy,
    include_hidden: bool,
    max_depth: int | None,
) -> Iterator[_WalkItem]:
    """Gitignore-aware fallback walker that never follows symlinks out of root."""

    def _walk(directory: Path, depth: int, active_rules: list[tuple[Path, PathSpec]]) -> Iterator[_WalkItem]:
        rules = _load_ignore_rules(directory, active_rules)
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError:
            return
        for entry in entries:
            name = entry.name
            if name == ".git":
                continue
            if not include_hidden and name.startswith("."):
                continue
            path_abs = Path(entry.path)
            try:
                is_symlink = entry.is_symlink()
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                continue

            # Confinement + sensitive-path filtering for every entry kind.
            try:
                policy.resolve(path_abs)
            except SecurityError:
                continue

            if is_symlink:
                # Do not follow symlinked directories (loops / escape risk).
                try:
                    resolved = path_abs.resolve(strict=True)
                except (OSError, RuntimeError):
                    continue
                if not resolved.is_relative_to(workspace_root) or resolved.is_dir():
                    continue
                if max_depth is not None and depth > max_depth:
                    continue
                if _is_ignored(path_abs, False, rules):
                    continue
                yield _WalkItem(abs_path=path_abs, rel=policy.relative(path_abs))
                continue

            if is_dir:
                if _is_ignored(path_abs, True, rules):
                    continue
                if max_depth is not None and depth >= max_depth:
                    continue
                yield from _walk(path_abs, depth + 1, rules)
            elif is_file:
                if max_depth is not None and depth > max_depth:
                    continue
                if _is_ignored(path_abs, False, rules):
                    continue
                yield _WalkItem(abs_path=path_abs, rel=policy.relative(path_abs))

    yield from _walk(start_dir, 1, [])


class WorkspaceTools:
    """All workspace-scoped operations backing the MCP tools.

    Methods run in a worker thread via the MCP layer. They raise ``ToolError``
    for user-facing failures and never touch files outside ``WORKSPACE_ROOT``.
    """

    def __init__(self, settings: Settings):
        self.settings = settings
        self.root = settings.workspace_root.resolve(strict=True)
        self.max_output_chars = settings.max_output_chars
        self.policy = WorkspacePolicy(self.root, settings.deny_globs)
        self.command_policy = CommandPolicy(
            workspace_root=self.root,
            path_policy=self.policy,
            allowed_prefixes=settings.allowed_cmd_prefixes,
            max_output_chars=settings.max_output_chars,
        )

    # -- helpers ------------------------------------------------------------
    def _resolve(self, user_path: str, *, allow_root: bool = True) -> Path:
        try:
            return self.policy.resolve(user_path, allow_root=allow_root)
        except SecurityError as exc:
            raise ToolError(str(exc)) from exc

    def _rel(self, resolved: Path) -> str:
        return self.policy.relative(resolved)

    def _require_readable_file(self, path: str) -> Path:
        resolved = self._resolve(path)
        if not resolved.exists():
            raise ToolError(f"File not found: {path!r}")
        if resolved.is_dir():
            raise ToolError(f"Path is a directory, not a file: {path!r}")
        if not resolved.is_file():
            raise ToolError(f"Path is not a regular file: {path!r}")
        return resolved

    # -- list_files ---------------------------------------------------------
    def list_files(self, path: str = ".", max_depth: int = 3, include_hidden: bool = False) -> str:
        if isinstance(max_depth, bool):
            raise ToolError("max_depth must be an integer >= 1.")
        try:
            depth = int(max_depth)
        except (TypeError, ValueError) as exc:
            raise ToolError("max_depth must be an integer >= 1.") from exc
        if depth < 1:
            raise ToolError("max_depth must be >= 1.")
        depth = min(depth, MAX_LIST_DEPTH)
        include_hidden = bool(include_hidden)

        target = self._resolve(path)
        if not target.exists():
            raise ToolError(f"Directory not found: {path!r}")
        if not target.is_dir():
            raise ToolError(f"list_files path must be a directory: {path!r}")

        rg_result = self._list_files_rg(target, depth, include_hidden)
        if rg_result is not None:
            files, hit_hard_limit = rg_result
        else:
            files = []
            hit_hard_limit = False
            for item in _walk_files(
                target,
                workspace_root=self.root,
                policy=self.policy,
                include_hidden=include_hidden,
                max_depth=depth,
            ):
                files.append(item.rel)
                if len(files) >= MAX_LIST_FILES_HARD:
                    hit_hard_limit = True
                    break

        files = sorted(dict.fromkeys(files))
        if not files:
            return f"(no files found under {self._display_dir(target)} within max_depth={depth})"
        output = "\n".join(files)
        if hit_hard_limit:
            output += f"\n\n[list limited to {len(files):,} files; narrow the path or reduce max_depth]"
        return truncate_output(output, self.max_output_chars)

    def _display_dir(self, target: Path) -> str:
        rel = self._rel(target)
        return "." if rel == "." else rel

    def _list_files_rg(
        self, target: Path, max_depth: int, include_hidden: bool
    ) -> tuple[list[str], bool] | None:
        rg = shutil.which("rg")
        if not rg:
            return None
        argv = [
            rg,
            "--files",
            "--color=never",
            "--no-messages",
            "--no-require-git",
            "--max-depth",
            str(max_depth),
        ]
        if include_hidden:
            argv.append("--hidden")
        argv.append(".")
        lines, hit_limit, rc = self._read_rg_lines(
            argv, cwd=target, max_lines=MAX_LIST_FILES_HARD, timeout=25
        )
        if rc not in (0, 1) and not hit_limit:
            return None
        results: list[str] = []
        for line in lines:
            rel_from_target = line[2:] if line.startswith("./") else line
            if not rel_from_target:
                continue
            rel_root = self._join_rel(target, rel_from_target)
            if rel_root is None:
                continue
            parts = rel_root.split("/")
            if ".git" in parts:
                continue
            if self.policy.is_denied_relative(rel_root):
                continue
            try:
                self.policy.resolve(target / rel_from_target)
            except SecurityError:
                continue
            results.append(rel_root)
        return results, hit_limit

    def _join_rel(self, cwd: Path, rel_from_cwd: str) -> str | None:
        """Join cwd-relative POSIX path onto workspace-relative cwd."""
        base = cwd.relative_to(self.root).as_posix()
        joined = PurePosixPath(rel_from_cwd) if base == "." else PurePosixPath(base, rel_from_cwd)
        text = joined.as_posix()
        if text == "." or text.startswith("../") or text == "..":
            return None
        return text

    def _read_rg_lines(
        self, argv: Sequence[str], *, cwd: Path, max_lines: int, timeout: float
    ) -> tuple[list[str], bool, int]:
        proc = subprocess.Popen(
            list(argv),
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        lines: list[str] = []
        hit_limit = False
        deadline = time.monotonic() + timeout
        assert proc.stdout is not None
        try:
            for raw_line in proc.stdout:
                if time.monotonic() > deadline:
                    proc.kill()
                    raise TimeoutError("ripgrep timed out")
                lines.append(raw_line.rstrip("\n"))
                if len(lines) >= max_lines:
                    hit_limit = True
                    proc.terminate()
                    break
            try:
                rc = proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait(timeout=1)
        except TimeoutError:
            proc.kill()
            proc.wait(timeout=2)
            return lines, hit_limit, 2
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
        if hit_limit and len(lines) >= max_lines:
            # Process was terminated by us; expose success-like code.
            return lines, True, 0
        return lines, hit_limit, rc

    # -- read_file ----------------------------------------------------------
    def read_file(self, path: str, start_line: int = 1, end_line: int = 250) -> str:
        try:
            start = int(start_line)
            end = int(end_line)
        except (TypeError, ValueError) as exc:
            raise ToolError("start_line and end_line must be integers.") from exc
        if start < 1:
            raise ToolError("start_line must be >= 1.")
        if end < start:
            raise ToolError("end_line must be >= start_line.")
        resolved = self._require_readable_file(path)
        rel = self._rel(resolved)

        try:
            with open(resolved, "rb") as probe:
                head = probe.read(8192)
        except OSError as exc:
            raise ToolError(f"Could not read {rel!r}: {exc}") from exc
        if b"\x00" in head:
            raise ToolError(f"Binary file not supported: {rel!r}")

        effective_end = min(end, start + MAX_READ_LINES - 1)
        requested_cap = end > start + MAX_READ_LINES - 1
        selected: list[tuple[int, str]] = []
        total = 0
        try:
            with open(resolved, "r", encoding="utf-8", errors="replace", newline=None) as handle:
                for lineno, raw_line in enumerate(handle, 1):
                    total = lineno
                    if start <= lineno <= effective_end:
                        line = raw_line[:-1] if raw_line.endswith("\n") else raw_line
                        selected.append((lineno, line))
        except OSError as exc:
            raise ToolError(f"Could not read {rel!r}: {exc}") from exc

        if total == 0:
            return f"{rel}: 0 lines total (empty file)"
        if start > total:
            return f"{rel}: {total} lines total; start_line {start} is beyond end of file."
        shown_end = min(effective_end, total)
        header = f"{rel}: {total} lines total (showing {start}-{shown_end})"
        if requested_cap and effective_end < end and effective_end < total:
            header = (
                f"{rel}: {total} lines total (showing {start}-{shown_end}; "
                f"range capped at {MAX_READ_LINES} lines per call)"
            )
        width = max(4, len(str(total)))
        numbered = [f"{lineno:>{width}} | {text}" for lineno, text in selected]
        rendered = "\n".join([header, *numbered])
        return truncate_output(rendered, self.max_output_chars)

    # -- search_code --------------------------------------------------------
    def search_code(
        self,
        query: str,
        path: str = ".",
        glob: str | None = None,
        max_results: int = 50,
    ) -> str:
        if not isinstance(query, str) or query == "":
            raise ToolError("query must be a non-empty string.")
        if "\x00" in query:
            raise ToolError("query must not contain NUL bytes.")
        try:
            limit = int(max_results)
        except (TypeError, ValueError) as exc:
            raise ToolError("max_results must be an integer >= 1.") from exc
        if limit < 1:
            raise ToolError("max_results must be >= 1.")
        limit = min(limit, MAX_SEARCH_RESULTS)

        target = self._resolve(path)
        if not target.exists():
            raise ToolError(f"Search path not found: {path!r}")
        if not (target.is_file() or target.is_dir()):
            raise ToolError(f"Search path must be a file or directory: {path!r}")

        result = self._search_rg(target, query, glob=glob, max_results=limit)
        if result is None:
            result = self._search_python(target, query, glob=glob, max_results=limit)
        matches, limited = result
        if not matches:
            return "(no matches)"
        output = "\n".join(matches)
        if limited:
            output += (
                f"\n\n[results limited to max_results={limit}; narrow the query/path or raise max_results "
                f"(cap {MAX_SEARCH_RESULTS})]"
            )
        return truncate_output(output, self.max_output_chars)

    def _search_rg(
        self, target: Path, query: str, *, glob: str | None, max_results: int
    ) -> tuple[list[str], bool] | None:
        rg = shutil.which("rg")
        if not rg:
            return None
        if target.is_dir():
            cwd = target
            target_arg = "."
        else:
            cwd = target.parent
            target_arg = target.name
        argv: list[str] = [
            rg,
            "--line-number",
            "--no-heading",
            "--color=never",
            "--no-messages",
            "--no-require-git",
            "--with-filename",
            "--max-columns",
            str(MAX_SEARCH_LINE_CHARS),
            "--max-columns-preview",
        ]
        if glob:
            argv.extend(["--glob", glob])
        argv.extend(["-e", query, "--", target_arg])

        proc = subprocess.Popen(
            argv,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        assert proc.stdout is not None and proc.stderr is not None
        results: list[str] = []
        limited = False
        raw_count = 0
        line_re = re.compile(r"^(.+?):(\d+):(.*)$")
        try:
            for raw_line in proc.stdout:
                raw_count += 1
                if raw_count > MAX_RAW_SEARCH_LINES:
                    limited = True
                    break
                line = raw_line.rstrip("\r\n")
                match = line_re.match(line)
                if not match:
                    continue
                file_part, lineno, text = match.group(1), match.group(2), match.group(3)
                rel_cwd = file_part[2:] if file_part.startswith("./") else file_part
                rel_root = self._join_rel(cwd, rel_cwd)
                if rel_root is None or ".git" in rel_root.split("/"):
                    continue
                if self.policy.is_denied_relative(rel_root):
                    continue
                try:
                    self.policy.resolve(cwd / rel_cwd)
                except SecurityError:
                    continue
                results.append(f"{rel_root}:{lineno}:{text}")
                if len(results) > max_results:
                    limited = True
                    break
            if limited and proc.poll() is None:
                proc.terminate()
            try:
                rc = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait(timeout=2)
            stderr_text = proc.stderr.read().strip()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
        if limited:
            results = results[:max_results]
            return results, True
        if rc not in (0, 1):
            detail = stderr_text[:600] if stderr_text else f"ripgrep exited with code {rc}"
            raise ToolError(f"Search failed (check the regular expression): {detail}")
        return results, False

    def _search_python(
        self, target: Path, query: str, *, glob: str | None, max_results: int
    ) -> tuple[list[str], bool]:
        try:
            regex = re.compile(query)
        except re.error as exc:
            raise ToolError(f"Invalid regular expression: {exc}") from exc

        def glob_ok(rel: str) -> bool:
            if not glob:
                return True
            pattern = glob
            negate = pattern.startswith("!")
            if negate:
                pattern = pattern[1:]
            matched = fnmatch.fnmatchcase(rel, pattern)
            if not matched:
                try:
                    matched = PurePosixPath(rel).match(pattern)
                except ValueError:
                    matched = False
            return (not matched) if negate else matched

        if target.is_file():
            resolved_target = self._resolve(str(target))
            items: Iterable[_WalkItem] = [_WalkItem(abs_path=resolved_target, rel=self._rel(resolved_target))]
        else:
            items = _walk_files(
                target,
                workspace_root=self.root,
                policy=self.policy,
                include_hidden=False,
                max_depth=None,
            )

        results: list[str] = []
        limited = False
        for item in items:
            if not glob_ok(item.rel):
                continue
            try:
                with open(item.abs_path, "rb") as probe:
                    if b"\x00" in probe.read(8192):
                        continue
                with open(item.abs_path, "r", encoding="utf-8", errors="replace", newline=None) as handle:
                    for lineno, raw_line in enumerate(handle, 1):
                        line = raw_line.rstrip("\r\n")
                        if len(line) > MAX_SEARCH_LINE_CHARS:
                            line = line[:MAX_SEARCH_LINE_CHARS] + " [... omitted end of long line]"
                        if regex.search(line):
                            results.append(f"{item.rel}:{lineno}:{line}")
                            if len(results) > max_results:
                                limited = True
                                break
            except OSError:
                continue
            if limited:
                break
        return results[:max_results], limited

    # -- find_files ---------------------------------------------------------
    @staticmethod
    def _glob_matches(pattern: str, rel_root: str, rel_target: str, name: str) -> bool:
        def _match(candidate: str) -> bool:
            patterns = [pattern]
            if pattern.startswith("**/"):
                # Globstar leading **/ also matches zero directories.
                patterns.append(pattern[3:])
            for candidate_pattern in patterns:
                if fnmatch.fnmatchcase(candidate, candidate_pattern):
                    return True
                try:
                    if PurePosixPath(candidate).match(candidate_pattern):
                        return True
                except ValueError:
                    continue
            return False

        if _match(rel_root) or _match(rel_target):
            return True
        return "/" not in pattern and fnmatch.fnmatchcase(name, pattern)

    def find_files(
        self,
        pattern: str,
        path: str = ".",
        include_hidden: bool = False,
        max_results: int = 50,
    ) -> str:
        if not isinstance(pattern, str) or not pattern.strip():
            raise ToolError("pattern must be a non-empty glob string.")
        pattern = pattern.strip()
        if "\x00" in pattern:
            raise ToolError("pattern must not contain NUL bytes.")
        try:
            limit = int(max_results)
        except (TypeError, ValueError) as exc:
            raise ToolError("max_results must be an integer >= 1.") from exc
        if limit < 1:
            raise ToolError("max_results must be >= 1.")
        limit = min(limit, MAX_FIND_RESULTS)

        target = self._resolve(path)
        if not target.exists():
            raise ToolError(f"Search path not found: {path!r}")
        if not (target.is_file() or target.is_dir()):
            raise ToolError(f"Search path must be a file or directory: {path!r}")

        if target.is_file():
            rel_root = self._rel(target)
            if self._glob_matches(pattern, rel_root, target.name, target.name):
                return rel_root
            return f"(no files matched {pattern!r})"

        matches: list[str] = []
        limited = False
        for item in _walk_files(
            target,
            workspace_root=self.root,
            policy=self.policy,
            include_hidden=bool(include_hidden),
            max_depth=None,
        ):
            try:
                rel_target = item.abs_path.relative_to(target).as_posix()
            except ValueError:
                rel_target = item.rel
            if not self._glob_matches(pattern, item.rel, rel_target, item.abs_path.name):
                continue
            matches.append(item.rel)
            if len(matches) > limit:
                limited = True
                break

        matches = sorted(dict.fromkeys(matches))[:limit]
        if not matches:
            return f"(no files matched {pattern!r})"
        output = "\n".join(matches)
        if limited:
            output += (
                f"\n\n[results limited to max_results={limit}; narrow the pattern/path or raise max_results "
                f"(cap {MAX_FIND_RESULTS})]"
            )
        return truncate_output(output, self.max_output_chars)

    # -- git_status_and_diff ------------------------------------------------
    def git_status_and_diff(self, staged: bool = False, path: str | None = None) -> str:
        if shutil.which("git") is None:
            raise ToolError("git executable not found on PATH.")
        git_base = ["git", "-C", str(self.root), "--no-pager", "-c", "color.ui=false", "-c", "core.quotepath=false"]
        rc, probe, _ = capture_argv(
            [*git_base, "rev-parse", "--is-inside-work-tree"],
            cwd=self.root,
            timeout=20,
            max_output_chars=2000,
        )
        if rc != 0 or probe.strip() != "true":
            raise ToolError("WORKSPACE_ROOT is not inside a Git work tree.")

        pathspec = "."
        if path is not None:
            resolved = self._resolve(path)
            rel = self._rel(resolved)
            pathspec = rel or "."

        status_argv = [
            *git_base,
            "status",
            "--short",
            "--branch",
            "--untracked-files=normal",
            "--",
            pathspec,
        ]
        rc, status_text, status_truncated = capture_argv(
            status_argv,
            cwd=self.root,
            timeout=30,
            max_output_chars=self.max_output_chars,
        )
        if rc != 0:
            raise ToolError(f"git status failed: {status_text.strip()[:1000]}")
        status_section = "## git status --short --branch\n" + (status_text.rstrip() or "(no output)")

        diff_label = "staged" if staged else "unstaged"
        remaining = self.max_output_chars - len(status_section) - 160
        if status_truncated or remaining < 256:
            diff_section = (
                f"## git diff ({diff_label})\n"
                "[diff omitted: git status alone reached the output limit; request a narrower path]"
            )
        else:
            diff_argv = [
                *git_base,
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
            ]
            if staged:
                diff_argv.append("--cached")
            diff_argv.extend(["--", pathspec])
            rc, diff_text, _ = capture_argv(
                diff_argv,
                cwd=self.root,
                timeout=30,
                max_output_chars=remaining,
            )
            if rc != 0:
                raise ToolError(f"git diff failed: {diff_text.strip()[:1000]}")
            diff_section = f"## git diff ({diff_label})\n" + (
                diff_text.rstrip() or f"(no {diff_label} changes)"
            )
        return truncate_output(status_section + "\n\n" + diff_section, self.max_output_chars)

    # -- edit_file ----------------------------------------------------------
    def _require_writable_mode(self) -> None:
        if self.settings.read_only:
            raise ToolError("Server is in read-only mode (READ_ONLY=true); file modifications are disabled.")

    def edit_file(self, path: str, old_text: str, new_text: str) -> str:
        self._require_writable_mode()
        if not isinstance(old_text, str) or old_text == "":
            raise ToolError("old_text must be a non-empty string.")
        if not isinstance(new_text, str):
            raise ToolError("new_text must be a string.")
        resolved = self._require_readable_file(path)
        rel = self._rel(resolved)
        try:
            size = resolved.stat().st_size
        except OSError as exc:
            raise ToolError(f"Could not stat {rel!r}: {exc}") from exc
        if size > MAX_EDIT_BYTES:
            raise ToolError(
                f"File {rel!r} is too large to edit safely ({size:,} bytes; limit {MAX_EDIT_BYTES:,})."
            )
        try:
            with open(resolved, "r", encoding="utf-8", newline="") as handle:
                original = handle.read()
        except UnicodeDecodeError as exc:
            raise ToolError(f"File {rel!r} is not valid UTF-8 text and cannot be edited.") from exc
        except OSError as exc:
            raise ToolError(f"Could not read {rel!r}: {exc}") from exc

        occurrences = original.count(old_text)
        if occurrences == 0:
            raise ToolError(
                f"old_text was not found in {rel!r}; no changes made. Re-read the file and copy the exact text."
            )
        if occurrences > 1:
            raise ToolError(
                f"old_text matches {occurrences} times in {rel!r}; refusing ambiguous edit. "
                "Include more surrounding context so old_text matches exactly once."
            )
        if old_text == new_text:
            return f"No changes made: old_text and new_text are identical in {rel!r}."
        updated = original.replace(old_text, new_text, 1)
        self._atomic_write(resolved, updated, preserve_mode=True)
        return f"Edited {rel}: replaced 1 occurrence."

    # -- multi_edit ---------------------------------------------------------
    def multi_edit(self, edits: Sequence[dict[str, Any]]) -> str:
        self._require_writable_mode()
        if not isinstance(edits, (list, tuple)) or not edits:
            raise ToolError("edits must be a non-empty list of edit objects.")
        if len(edits) > MAX_MULTI_EDITS:
            raise ToolError(
                f"Too many edits in one call ({len(edits)}; max {MAX_MULTI_EDITS}). "
                "Split the work into smaller batches."
            )

        originals: dict[Path, str] = {}
        contents: dict[Path, str] = {}
        rels: dict[Path, str] = {}
        counts: dict[Path, int] = {}

        for index, edit in enumerate(edits, 1):
            if not isinstance(edit, dict):
                raise ToolError(f"edit {index} must be an object with path, old_text, and new_text.")
            path = edit.get("path")
            old_text = edit.get("old_text")
            new_text = edit.get("new_text")
            if not isinstance(path, str) or path == "":
                raise ToolError(f"edit {index}: path must be a non-empty string.")
            if not isinstance(old_text, str) or old_text == "":
                raise ToolError(f"edit {index}: old_text must be a non-empty string.")
            if not isinstance(new_text, str):
                raise ToolError(f"edit {index}: new_text must be a string.")

            resolved = self._require_readable_file(path)
            rel = self._rel(resolved)
            if resolved not in contents:
                try:
                    size = resolved.stat().st_size
                except OSError as exc:
                    raise ToolError(f"Could not stat {rel!r}: {exc}") from exc
                if size > MAX_EDIT_BYTES:
                    raise ToolError(
                        f"File {rel!r} is too large to edit safely ({size:,} bytes; limit {MAX_EDIT_BYTES:,})."
                    )
                try:
                    with open(resolved, "r", encoding="utf-8", newline="") as handle:
                        original = handle.read()
                except UnicodeDecodeError as exc:
                    raise ToolError(f"File {rel!r} is not valid UTF-8 text and cannot be edited.") from exc
                except OSError as exc:
                    raise ToolError(f"Could not read {rel!r}: {exc}") from exc
                originals[resolved] = original
                contents[resolved] = original
                rels[resolved] = rel
                counts[resolved] = 0

            current = contents[resolved]
            occurrences = current.count(old_text)
            if occurrences == 0:
                raise ToolError(
                    f"edit {index} ({rel}): old_text was not found; no changes made. "
                    "Re-read the file and copy the exact text."
                )
            if occurrences > 1:
                raise ToolError(
                    f"edit {index} ({rel}): old_text matches {occurrences} times; refusing ambiguous edit. "
                    "Include more surrounding context so old_text matches exactly once."
                )
            if old_text == new_text:
                continue
            contents[resolved] = current.replace(old_text, new_text, 1)
            counts[resolved] += 1

        changed = {path: content for path, content in contents.items() if content != originals[path]}
        if not changed:
            return "No changes made: all edits were no-ops."

        self._atomic_write_many(changed)
        total = sum(counts[path] for path in changed)
        summary = [f"Edited {len(changed)} file(s) with {total} replacement(s):"]
        for path in changed:
            summary.append(f"- {rels[path]}: {counts[path]}")
        return "\n".join(summary)

    def _atomic_write_many(self, changes: dict[Path, str]) -> None:
        staged: list[tuple[Path, Path]] = []
        try:
            for resolved, content in changes.items():
                parent = resolved.parent
                mode: int | None = None
                if resolved.exists():
                    try:
                        mode = stat.S_IMODE(resolved.stat().st_mode)
                    except OSError:
                        mode = None
                if mode is None:
                    current_umask = os.umask(0)
                    os.umask(current_umask)
                    mode = 0o666 & ~current_umask
                try:
                    fd, tmp_name = tempfile.mkstemp(
                        prefix=f".{resolved.name}.", suffix=".tmp", dir=str(parent)
                    )
                    staged.append((Path(tmp_name), resolved))
                    with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                        handle.write(content)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.chmod(tmp_name, mode)
                except UnicodeEncodeError as exc:
                    raise ToolError("Content is not valid UTF-8 text.") from exc
                except OSError as exc:
                    raise ToolError(f"Could not stage write for {self._rel(resolved)!r}: {exc}") from exc

            for tmp_path, resolved in staged:
                try:
                    os.replace(tmp_path, resolved)
                except OSError as exc:
                    raise ToolError(f"Could not write {self._rel(resolved)!r}: {exc}") from exc
        finally:
            for tmp_path, _resolved in staged:
                if tmp_path.exists():
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass

    # -- move_file / delete_file -------------------------------------------
    def move_file(
        self,
        path: str,
        destination: str,
        overwrite: bool = False,
        create_dirs: bool = False,
    ) -> str:
        self._require_writable_mode()
        src = self._resolve(path, allow_root=False)
        if not src.exists():
            raise ToolError(f"Source not found: {path!r}")
        if src.is_dir():
            raise ToolError("move_file only moves regular files, not directories.")
        if not src.is_file():
            raise ToolError(f"Source is not a regular file: {path!r}")

        dest = self._resolve(destination, allow_root=False)
        if dest == src:
            return f"No changes made: source and destination are the same ({self._rel(src)})."
        if dest.exists():
            if dest.is_dir():
                raise ToolError(f"Destination is a directory: {destination!r}")
            if not overwrite:
                raise ToolError(
                    f"Destination already exists: {destination!r}; pass overwrite=true to replace it."
                )
        parent = dest.parent
        if not parent.exists():
            if not create_dirs:
                raise ToolError(
                    f"Parent directory does not exist for {destination!r}; pass create_dirs=true to create it."
                )
            try:
                parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise ToolError(f"Could not create parent directory for {destination!r}: {exc}") from exc
            try:
                parent_resolved = parent.resolve(strict=True)
            except OSError as exc:
                raise ToolError(f"Could not resolve parent directory for {destination!r}: {exc}") from exc
            if not parent_resolved.is_relative_to(self.root):
                raise ToolError(f"Access denied: parent of {destination!r} resolves outside WORKSPACE_ROOT.")
            self.policy.ensure_inside(parent_resolved)
        elif not parent.is_dir():
            raise ToolError(f"Parent path is not a directory for {destination!r}.")

        rel_src = self._rel(src)
        rel_dest = self._rel(dest)
        try:
            os.replace(src, dest)
        except OSError as exc:
            raise ToolError(f"Could not move {rel_src!r} to {rel_dest!r}: {exc}") from exc
        return f"Moved {rel_src} -> {rel_dest}."

    def delete_file(self, path: str) -> str:
        self._require_writable_mode()
        resolved = self._resolve(path, allow_root=False)
        if not resolved.exists():
            raise ToolError(f"File not found: {path!r}")
        if resolved.is_dir():
            raise ToolError(f"Path is a directory; delete_file only removes files: {path!r}")
        if not resolved.is_file():
            raise ToolError(f"Path is not a regular file: {path!r}")
        rel = self._rel(resolved)
        try:
            resolved.unlink()
        except OSError as exc:
            raise ToolError(f"Could not delete {rel!r}: {exc}") from exc
        return f"Deleted {rel}."

    # -- write_file ---------------------------------------------------------
    def write_file(self, path: str, content: str, create_dirs: bool = False) -> str:
        self._require_writable_mode()
        if not isinstance(content, str):
            raise ToolError("content must be a string.")
        resolved = self._resolve(path, allow_root=False)
        if resolved.exists() and resolved.is_dir():
            raise ToolError(f"Path is a directory, cannot write file: {path!r}")
        parent = resolved.parent
        if not parent.exists():
            if not create_dirs:
                raise ToolError(
                    f"Parent directory does not exist for {path!r}; pass create_dirs=true to create it."
                )
            try:
                parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise ToolError(f"Could not create parent directory for {path!r}: {exc}") from exc
            # Re-verify after creation (defends against symlink swaps in parents).
            try:
                parent_resolved = parent.resolve(strict=True)
            except OSError as exc:
                raise ToolError(f"Could not resolve parent directory for {path!r}: {exc}") from exc
            if not parent_resolved.is_relative_to(self.root):
                raise ToolError(f"Access denied: parent of {path!r} resolves outside WORKSPACE_ROOT.")
            self.policy.ensure_inside(parent_resolved)
        elif not parent.is_dir():
            raise ToolError(f"Parent path is not a directory for {path!r}.")
        existed = resolved.exists()
        self._atomic_write(resolved, content, preserve_mode=existed)
        rel = self._rel(resolved)
        verb = "Overwrote" if existed else "Wrote"
        return f"{verb} {rel} ({len(content.encode('utf-8'))} bytes)."

    def _atomic_write(self, resolved: Path, content: str, *, preserve_mode: bool) -> None:
        parent = resolved.parent
        mode: int | None = None
        if preserve_mode and resolved.exists():
            try:
                mode = stat.S_IMODE(resolved.stat().st_mode)
            except OSError:
                mode = None
        if mode is None:
            # mkstemp creates 0600 files; new files should follow the process
            # umask (typically 0644) so they behave like normal files.
            current_umask = os.umask(0)
            os.umask(current_umask)
            mode = 0o666 & ~current_umask
        tmp_name: str | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=f".{resolved.name}.", suffix=".tmp", dir=str(parent))
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_name, mode)
            os.replace(tmp_name, resolved)
            tmp_name = None
        except UnicodeEncodeError as exc:
            raise ToolError("Content is not valid UTF-8 text.") from exc
        except OSError as exc:
            raise ToolError(f"Could not write {self._rel(resolved)!r}: {exc}") from exc
        finally:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

    # -- run_command --------------------------------------------------------
    def run_command(self, command: str, cwd: str = ".", timeout_sec: int = 30) -> CommandResult:
        working_dir = self._resolve(cwd)
        if not working_dir.exists():
            raise ToolError(f"cwd does not exist inside WORKSPACE_ROOT: {cwd!r}")
        if not working_dir.is_dir():
            raise ToolError(f"cwd is not a directory: {cwd!r}")
        return self.command_policy.execute(command, cwd=working_dir, timeout_sec=timeout_sec)
