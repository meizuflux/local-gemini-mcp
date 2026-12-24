"""Workspace confinement, sensitive-path policy, and output truncation."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path, PurePosixPath
from typing import Iterable, Sequence


class SecurityError(Exception):
    """Base class for policy violations."""


class PathOutsideWorkspaceError(SecurityError):
    """A path resolves outside WORKSPACE_ROOT."""


class SensitivePathError(SecurityError):
    """A path matches the sensitive-file denylist."""


def truncate_output(text: str, max_chars: int) -> str:
    """Bound text to roughly ``max_chars`` plus a clear truncation notice.

    Cuts on a newline when one exists in the second half of the allowed window,
    so numbered output and diffs are not chopped mid-line when avoidable.
    """
    if max_chars < 1:
        raise ValueError("max_chars must be positive")
    if len(text) <= max_chars:
        return text
    total = len(text)
    cut = text.rfind("\n", 0, max_chars + 1)
    if cut < max_chars // 2:
        cut = max_chars
    kept = text[:cut].rstrip("\n")
    omitted = total - len(kept)
    notice = f"\n\n[truncated: {omitted:,} of {total:,} characters omitted; limit {max_chars:,}]"
    return kept + notice


class WorkspacePolicy:
    """Resolve paths safely inside a single workspace root and deny secrets."""

    def __init__(self, workspace_root: Path, deny_globs: Sequence[str]):
        self.root = workspace_root.resolve(strict=True)
        self.deny_globs = tuple(deny_globs)

    # -- deny-list matching -------------------------------------------------
    def is_denied_relative(self, rel_path: str | PurePosixPath) -> bool:
        """Return True when a workspace-relative POSIX path matches DENY_GLOBS."""
        rel = str(rel_path).replace("\\", "/")
        while rel.startswith("./"):
            rel = rel[2:]
        rel = rel.rstrip("/")
        if rel in {"", "."}:
            return False
        name = rel.rsplit("/", 1)[-1]
        for raw_pattern in self.deny_globs:
            pattern = raw_pattern.strip().replace("\\", "/")
            if not pattern:
                continue
            if pattern.startswith("~/"):
                pattern = pattern[2:]
            pattern = pattern.lstrip("/")
            if not pattern:
                continue
            if "/" not in pattern:
                if fnmatch.fnmatchcase(name, pattern):
                    return True
                continue
            if fnmatch.fnmatchcase(rel, pattern):
                return True
            try:
                if PurePosixPath(rel).match(pattern):
                    return True
                if pattern.startswith("**/") and PurePosixPath(rel).match(pattern[3:]):
                    return True
            except ValueError:
                # Malformed pattern: ignore rather than crash tool calls.
                continue
        return False

    def _check_not_denied(self, rel_posix: str, original: str) -> None:
        if self.is_denied_relative(rel_posix):
            show = original if len(original) <= 160 else original[:157] + "..."
            raise SensitivePathError(
                f"Access denied: {show!r} matches the sensitive-file policy (DENY_GLOBS)."
            )

    # -- path confinement ---------------------------------------------------
    def resolve(self, user_path: str | os.PathLike[str], *, allow_root: bool = True) -> Path:
        """Resolve ``user_path`` and guarantee it stays inside WORKSPACE_ROOT.

        Absolute paths are accepted only when they point inside the workspace.
        ``..`` traversal and symlinks escaping the workspace are rejected after
        ``Path.resolve()``. Sensitive-path patterns are checked against both
        the resolved path and the lexical path so secret-looking symlinks are
        not used to bypass the denylist.
        """
        raw = os.fspath(user_path)
        if not isinstance(raw, str):
            raw = raw.decode("utf-8", errors="strict")
        if "\x00" in raw:
            raise SecurityError("Invalid path: NUL byte is not allowed.")
        if raw == "":
            raw = "."
        try:
            candidate = Path(raw).expanduser()
            joined = candidate if candidate.is_absolute() else self.root / candidate
            resolved = joined.resolve(strict=False)
        except (OSError, RuntimeError, ValueError) as exc:
            raise SecurityError(f"Invalid path {raw!r}: {exc}") from exc

        if not resolved.is_relative_to(self.root):
            raise PathOutsideWorkspaceError(
                f"Access denied: {raw!r} resolves outside WORKSPACE_ROOT."
            )

        try:
            lexical = Path(os.path.normpath(os.fspath(joined)))
            if lexical.is_relative_to(self.root):
                self._check_not_denied(lexical.relative_to(self.root).as_posix(), raw)
        except ValueError:
            pass
        self._check_not_denied(resolved.relative_to(self.root).as_posix(), raw)

        if not allow_root and resolved == self.root:
            raise SecurityError("This operation requires a path inside WORKSPACE_ROOT, not the root itself.")
        return resolved

    def relative(self, resolved_path: Path) -> str:
        """Return a workspace-relative POSIX path."""
        try:
            rel = resolved_path.relative_to(self.root)
        except ValueError as exc:
            raise PathOutsideWorkspaceError("Path is outside WORKSPACE_ROOT.") from exc
        return rel.as_posix()

    def ensure_inside(self, resolved_path: Path) -> None:
        if not resolved_path.is_relative_to(self.root):
            raise PathOutsideWorkspaceError("Access denied: path resolves outside WORKSPACE_ROOT.")

    # -- command preflight helper ------------------------------------------
    def sensitive_reference_in_tokens(
        self,
        tokens: Iterable[str],
        *,
        cwd: Path,
    ) -> str | None:
        """Best-effort detection of a denied path named in command arguments.

        This is defense-in-depth for ``run_command`` (which is not an OS
        sandbox): it catches obvious forms such as ``cat .env`` or
        ``echo x > .env`` before the shell runs.
        """
        for token in tokens:
            if not token or token.startswith("-") or "://" in token:
                continue
            if any(ch.isspace() for ch in token):
                continue
            candidates = [token]
            if "=" in token:
                candidates.append(token.split("=", 1)[1])
            for candidate in candidates:
                if not candidate or candidate.startswith("-"):
                    continue
                # Direct relative/tilde spelling.
                stripped = candidate[2:] if candidate.startswith("~/") else candidate
                if stripped and not Path(stripped).is_absolute():
                    while stripped.startswith("./"):
                        stripped = stripped[2:]
                    if self.is_denied_relative(stripped):
                        return stripped
                    if self.is_denied_relative(Path(stripped).name):
                        return Path(stripped).name
                try:
                    p = Path(candidate).expanduser()
                    if not p.is_absolute():
                        p = cwd / p
                    resolved = p.resolve(strict=False)
                    if resolved.is_relative_to(self.root):
                        rel = resolved.relative_to(self.root).as_posix()
                        if self.is_denied_relative(rel):
                            return rel
                except (OSError, RuntimeError, ValueError):
                    continue
        return None
