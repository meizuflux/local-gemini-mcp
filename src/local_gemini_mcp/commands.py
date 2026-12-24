"""Scoped terminal command execution with safety guards and bounded output."""

from __future__ import annotations

import os
import re
import shlex
import signal
import subprocess
import threading
from dataclasses import dataclass
from collections.abc import Mapping, Sequence
from pathlib import Path

from mcp.server.mcpserver.exceptions import ToolError

from .security import WorkspacePolicy

HARD_TIMEOUT_CAP_SEC = 120
DEFAULT_TIMEOUT_SEC = 30
MAX_COMMAND_CHARS = 20_000

# Never expose deployment/control-plane credentials to commands or child tools.
_STRIPPED_ENV_KEYS = frozenset(
    {
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_API_KEY",
        "CLOUDFLARE_EMAIL",
        "CLOUDFLARE_API_USER_SERVICE_KEY",
        "CF_API_TOKEN",
        "CF_ACCESS_CLIENT_ID",
        "CF_ACCESS_CLIENT_SECRET",
    }
)

_FORK_BOMB_PATTERNS = (
    # :(){ :|:& };:
    r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
    # name(){ name|name& };name
    r"([A-Za-z_:][A-Za-z0-9_:]*)\s*\(\s*\)\s*\{[^}]*\1\s*\|\s*\1\s*&[^}]*\}\s*;\s*\1",
)
_PIPE_TO_SHELL_PATTERNS = (
    # curl/wget/fetch ... | sh (also bash/zsh/dash/ksh/fish and common interpreters)
    r"\b(?:curl|wget|fetch)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:/\S*/)?"
    r"(?:ba|z|da|k|fi)?sh\b",
    r"\b(?:curl|wget|fetch)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:/\S*/)?"
    r"(?:python[0-9.]*|perl|ruby|node|php)\b",
    # bash <(curl ...) and eval "$(curl ...)"
    r"\b(?:ba|z|da|k)?sh\b[^;\n]*<\(\s*(?:curl|wget|fetch)\b",
    r"\b(?:ba|z|da|k)?sh\b[^;\n]*(?:\$\(|`)[^)`\n]*\b(?:curl|wget|fetch)\b",
    r"\beval\b[^;\n]*(?:\$\(|`)[^)`\n]*\b(?:curl|wget|fetch)\b",
)
_BLOCK_DEVICE_WRITE_RE = re.compile(
    r"(?:of=|>\s*)/dev/(?:sd|disk|rdisk|nvme|mmcblk|hd|vd|xvd)[A-Za-z0-9]*"
)
_FIND_ROOT_DELETE_RE = re.compile(
    r"\bfind\s+/(?:\s|$)[^;\n]*?(?:-delete\b|-exec\s+rm\b)"
)
_CHMOD_ROOT_RE = re.compile(
    r"\b(?:chmod|chown)\s+(?:-\S+\s+)*-\w*R\w*\s+\S+\s+/(?:\s|$)"
)

_COMPILED_FORK_BOMBS = tuple(re.compile(p, re.IGNORECASE | re.DOTALL) for p in _FORK_BOMB_PATTERNS)
_COMPILED_PIPE_TO_SHELL = tuple(re.compile(p, re.IGNORECASE | re.DOTALL) for p in _PIPE_TO_SHELL_PATTERNS)

_SHELL_SEPARATORS = frozenset({";", "&&", "||", "|", "|&", "&", "(", ")", ";;"})
_REDIRECTION_CHARS = frozenset("<>")
_ENV_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_PRIVILEGED_COMMANDS = frozenset({"sudo", "doas", "su"})
_WRAPPER_COMMANDS = frozenset({"command", "builtin", "exec", "nohup", "time", "env"})
_SYSTEM_POWER_COMMANDS = frozenset({"shutdown", "reboot", "halt", "poweroff"})
_FILESYSTEM_DESTROY_COMMANDS = frozenset({"wipefs", "fdisk", "sfdisk", "gdisk", "parted", "mke2fs"})
_SHELL_COMMANDS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
_XARGS_SHORT_WITH_ARG = frozenset({"a", "d", "E", "I", "L", "n", "P", "s"})
_XARGS_LONG_WITH_ARG = frozenset(
    {"--arg-file", "--delimiter", "--eof", "--replace", "--max-lines", "--max-args", "--max-procs", "--max-chars"}
)
_MAX_NESTING_DEPTH = 4


@dataclass(frozen=True)
class CommandResult:
    """Result returned by run_command: text (for MCP) + process exit code."""

    text: str
    exit_code: int


@dataclass(frozen=True)
class RawProcessResult:
    """Bounded capture of a child process's combined stdout/stderr."""

    output: str
    total_chars: int
    exit_code: int
    timed_out: bool

    @property
    def was_truncated(self) -> bool:
        return self.total_chars > len(self.output)


def tool_error(message: str, *, exit_code: int = 1) -> ToolError:
    exc = ToolError(message)
    exc.exit_code = exit_code  # type: ignore[attr-defined]
    return exc


def command_blocked(reason: str) -> ToolError:
    return tool_error(f"Command blocked by safety policy: {reason}", exit_code=126)


def normalize_timeout(timeout_sec: int | float) -> int:
    """Validate and clamp timeout_sec to the hard 120 second cap."""
    if isinstance(timeout_sec, bool):
        raise tool_error("timeout_sec must be an integer between 1 and 120.", exit_code=2)
    try:
        value = int(timeout_sec)
    except (TypeError, ValueError) as exc:
        raise tool_error("timeout_sec must be an integer between 1 and 120.", exit_code=2) from exc
    if value < 1:
        raise tool_error("timeout_sec must be at least 1 second.", exit_code=2)
    return min(value, HARD_TIMEOUT_CAP_SEC)


def clean_environment(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Copy the environment, stripping deployment credentials and noisy paging."""
    env = {
        key: value
        for key, value in (os.environ if base is None else base).items()
        if key.upper() not in _STRIPPED_ENV_KEYS
    }
    env.update({"GIT_PAGER": "cat", "PAGER": "cat", "GIT_TERMINAL_PROMPT": "0"})
    return env


def _extract_command_substitutions(command: str) -> list[str]:
    """Return command strings executed via backticks or $(...) (outside single quotes)."""
    found: list[str] = []
    i = 0
    n = len(command)
    quote: str | None = None
    while i < n:
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if quote == '"':
            if ch == '"':
                quote = None
                i += 1
                continue
        else:
            if ch in ("'", '"'):
                quote = ch
                i += 1
                continue

        # Backtick command substitution (active both unquoted and inside double quotes).
        if ch == "`":
            j = i + 1
            buf: list[str] = []
            while j < n:
                if command[j] == "\\" and j + 1 < n and command[j + 1] in ("`", "\\", "$"):
                    buf.append(command[j + 1])
                    j += 2
                    continue
                if command[j] == "`":
                    break
                buf.append(command[j])
                j += 1
            if j < n and "".join(buf).strip():
                found.append("".join(buf))
            i = j + 1
            continue

        # $(...) command substitution with balanced parentheses.
        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            j = i + 2
            depth = 1
            buf = []
            inner_quote: str | None = None
            while j < n and depth > 0:
                c = command[j]
                if inner_quote == "'":
                    if c == "'":
                        inner_quote = None
                    buf.append(c)
                    j += 1
                    continue
                if c == "\\":
                    buf.append(c)
                    if j + 1 < n:
                        buf.append(command[j + 1])
                        j += 2
                    else:
                        j += 1
                    continue
                if inner_quote == '"':
                    if c == '"':
                        inner_quote = None
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                        if depth == 0:
                            j += 1
                            break
                    buf.append(c)
                    j += 1
                    continue
                if c in ("'", '"'):
                    inner_quote = c
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        j += 1
                        break
                buf.append(c)
                j += 1
            if "".join(buf).strip():
                found.append("".join(buf))
            i = j
            continue
        i += 1
    return found


def _replace_unquoted_newlines(command: str) -> str:
    """Turn unquoted newlines into ``;`` so token parsing sees separate commands."""
    out: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in command:
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote != "'":
            out.append(ch)
            escaped = True
            continue
        if quote:
            if ch == quote:
                quote = None
            out.append(ch)
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
        elif ch in "\r\n":
            out.append(";")
        else:
            out.append(ch)
    return "".join(out)


def _tokenize(command: str) -> list[str]:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    return list(lexer)


def _is_shell_operator_token(token: str) -> bool:
    return bool(token) and all(ch in "();<>|&" for ch in token)


def _disallowed_shell_syntax(command: str) -> str | None:
    """Detect shell composition/substitution for strict allowlist mode.

    Returns a human-readable reason, or None when the command is a single
    simple command with quoting only.
    """
    quote: str | None = None
    escaped = False
    i = 0
    while i < len(command):
        ch = command[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if quote == '"':
            if ch == '"':
                quote = None
                i += 1
                continue
            if ch == "`" or (ch == "$" and i + 1 < len(command) and command[i + 1] == "("):
                return "command substitution is not allowed when ALLOWED_CMD_PREFIXES is set"
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch in "\r\n":
            return "multi-line commands are not allowed when ALLOWED_CMD_PREFIXES is set"
        if ch == "`" or (ch == "$" and i + 1 < len(command) and command[i + 1] == "("):
            return "command substitution is not allowed when ALLOWED_CMD_PREFIXES is set"
        if ch in ";|&<>()":
            return "shell chaining/redirection is not allowed when ALLOWED_CMD_PREFIXES is set"
        i += 1
    return None


def _strip_redirections(tokens: Sequence[str]) -> list[str]:
    """Remove redirection operators and their targets from a simple command."""
    cleaned: list[str] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token and all(ch in _REDIRECTION_CHARS for ch in token):
            i += 1
            # Drop a file descriptor immediately before the operator (e.g. 2>).
            if cleaned and cleaned[-1].isdigit():
                cleaned.pop()
            # Drop the redirection target (e.g. file, &1, /dev/null).
            if i < len(tokens):
                i += 1
            continue
        cleaned.append(token)
        i += 1
    return cleaned


def _split_segments(tokens: Sequence[str]) -> list[list[str]]:
    segments: list[list[str]] = []
    current: list[str] = []
    for token in tokens:
        if token in _SHELL_SEPARATORS or (token and all(ch in ";&|()" for ch in token)):
            if current:
                segments.append(current)
                current = []
            continue
        current.append(token)
    if current:
        segments.append(current)
    return segments


def _command_from_segment(segment: Sequence[str]) -> tuple[str, list[str]] | None:
    tokens = _strip_redirections(segment)
    idx = 0
    while idx < len(tokens):
        token = tokens[idx]
        if _ENV_ASSIGNMENT_RE.match(token):
            idx += 1
            continue
        base = os.path.basename(token)
        if base in _WRAPPER_COMMANDS:
            idx += 1
            # Skip wrapper flags/assignments (conservatively; wrappers like
            # `env -i VAR=1 cmd` are unusual in agent commands).
            while idx < len(tokens) and (tokens[idx].startswith("-") or _ENV_ASSIGNMENT_RE.match(tokens[idx])):
                idx += 1
            continue
        return base, list(tokens[idx:])
    return None


def _rm_target_is_dangerous(target: str, *, cwd: Path, workspace_root: Path) -> bool:
    """True when a recursive rm target is the workspace, its ancestor, or outside it."""
    if not target:
        return False
    text = target
    if "`" in text or "$(" in text:
        return True
    text = text.replace("${HOME}", "~").replace("$HOME", "~")
    if text.startswith("~"):
        expanded = os.path.expanduser(text)
        # Unknown ~user names cannot be resolved here; refuse conservatively
        # rather than letting the shell expand them outside the workspace.
        if expanded.startswith("~"):
            return True
        text = expanded
    if "$" in text or "`" in text or "{" in text or "}" in text:
        return True
    glob_positions = [i for i, ch in enumerate(text) if ch in "*?["]
    has_glob = bool(glob_positions)
    base = text[: glob_positions[0]] if has_glob else text
    if base.endswith("/") and base != "/":
        base = base.rstrip("/")
    if not base:
        base = "."
    try:
        candidate = Path(base).expanduser()
        if not candidate.is_absolute():
            candidate = cwd / candidate
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return True
    root = workspace_root
    if resolved == root:
        return True
    if root.is_relative_to(resolved):
        # Target is an ancestor of the workspace (including /, /Users, ..).
        return True
    if not resolved.is_relative_to(root):
        return True
    return False


def _check_rm(args: Sequence[str], *, cwd: Path, workspace_root: Path) -> str | None:
    recursive = False
    targets: list[str] = []
    after_double_dash = False
    for token in args[1:]:
        if not after_double_dash and token == "--":
            after_double_dash = True
            continue
        if not after_double_dash and token.startswith("-") and token != "-":
            if token.startswith("--"):
                if token == "--recursive":
                    recursive = True
            elif "r" in token or "R" in token:
                recursive = True
            continue
        targets.append(token)
    if not recursive:
        return None
    for target in targets:
        if _rm_target_is_dangerous(target, cwd=cwd, workspace_root=workspace_root):
            return (
                "recursive rm may only target paths strictly inside WORKSPACE_ROOT "
                f"(refused target {target!r})"
            )
    return None


def _check_segment(
    command: str,
    args: Sequence[str],
    *,
    cwd: Path,
    workspace_root: Path,
    raw_tokens: Sequence[str],
) -> str | None:
    base = command
    if base in _PRIVILEGED_COMMANDS:
        return f"privileged command {base!r} is not allowed"
    if base in _SYSTEM_POWER_COMMANDS:
        return f"system power command {base!r} is not allowed"
    if base.startswith("mkfs") or base in _FILESYSTEM_DESTROY_COMMANDS:
        return f"filesystem formatting/partitioning command {base!r} is not allowed"
    if base == "diskutil" and len(args) > 1:
        sub = args[1].lower()
        if sub.startswith(("erase", "zero", "partition", "reformat", "secureerase")):
            return "diskutil erase/partition operations are not allowed"
    if base == "dd":
        if any(arg.lower().startswith("of=/dev/") for arg in args[1:]):
            return "dd writing directly to a device node is not allowed"
    if base == "rm":
        reason = _check_rm(args, cwd=cwd, workspace_root=workspace_root)
        if reason:
            return reason
    if base == "kill":
        flags = {arg for arg in args[1:] if arg.startswith("-")}
        targets = [arg for arg in args[1:] if not arg.startswith("-")]
        if ("-1" in targets or "1" in targets) and any(
            f in {"-9", "-KILL", "-SIGKILL"} or f.startswith("-9") for f in flags
        ):
            return "killing all processes is not allowed"
    # Token-level catches for wrappers such as `xargs sudo` or `find -exec sudo`.
    for token in raw_tokens:
        name = os.path.basename(token)
        if name in _PRIVILEGED_COMMANDS:
            return f"privileged command {name!r} is not allowed"
        if name.startswith("mkfs"):
            return f"filesystem formatting command {name!r} is not allowed"
    return None


def _shell_dash_c_script(args: Sequence[str]) -> str | None:
    """Return the script passed via `sh -c`/`bash -lc` style flags, if any."""
    for index, token in enumerate(args[1:], start=1):
        if token == "--":
            return None
        if token.startswith("-") and not token.startswith("--") and len(token) > 1:
            if "c" in token[1:] and index + 1 < len(args):
                return args[index + 1]
    return None


def _xargs_command_tokens(args: Sequence[str]) -> list[str]:
    """Extract the command portion from an xargs invocation (best effort)."""
    i = 1
    while i < len(args):
        token = args[i]
        if token == "--":
            return list(args[i + 1 :])
        if token.startswith("--"):
            if "=" in token:
                i += 1
            elif token in _XARGS_LONG_WITH_ARG:
                i += 2
            else:
                i += 1
            continue
        if token.startswith("-") and token != "-":
            if len(token) == 2 and token[1] in _XARGS_SHORT_WITH_ARG:
                i += 2
            else:
                # Attached option argument (e.g. -n1, -I{}) or flag cluster.
                i += 1
            continue
        return list(args[i:])
    return []


def _find_exec_commands(args: Sequence[str]) -> list[list[str]]:
    """Collect command token lists following -exec/-execdir/-ok/-okdir in find."""
    commands: list[list[str]] = []
    i = 1
    while i < len(args):
        if args[i] in {"-exec", "-execdir", "-ok", "-okdir"}:
            i += 1
            collected: list[str] = []
            while i < len(args) and args[i] not in {"+", ";"}:
                collected.append(args[i])
                i += 1
            if collected:
                commands.append(collected)
        i += 1
    return commands


def check_command_safety(
    command: str,
    *,
    cwd: Path,
    workspace_root: Path,
    policy: WorkspacePolicy,
    allowed_prefixes: Sequence[Sequence[str]] = (),
    strict_allowlist: bool = False,
    _depth: int = 0,
) -> list[str]:
    """Validate a command and return shell tokens; raises ToolError on refusal."""
    if _depth > _MAX_NESTING_DEPTH:
        raise command_blocked("command nesting is too deep to validate safely.")
    if not isinstance(command, str) or not command.strip():
        raise tool_error("command must be a non-empty string.", exit_code=2)
    if "\x00" in command:
        raise command_blocked("NUL bytes are not allowed in commands.")
    if len(command) > MAX_COMMAND_CHARS:
        raise command_blocked(f"command is too long (limit {MAX_COMMAND_CHARS:,} characters).")

    # Raw catastrophic patterns (checked before execution regardless of quoting).
    for pattern in _COMPILED_FORK_BOMBS:
        if pattern.search(command):
            raise command_blocked("fork bomb pattern detected.")
    for pattern in _COMPILED_PIPE_TO_SHELL:
        if pattern.search(command):
            raise command_blocked("downloading and piping content into a shell/interpreter is not allowed.")
    if _BLOCK_DEVICE_WRITE_RE.search(command):
        raise command_blocked("writing directly to a block device is not allowed.")
    if _FIND_ROOT_DELETE_RE.search(command):
        raise command_blocked("recursive find deletion from '/' is not allowed.")
    if _CHMOD_ROOT_RE.search(command):
        raise command_blocked("recursive chmod/chown on '/' is not allowed.")

    # Inspect nested commands in substitutions and shell/eval/xargs/find -exec
    # so wrappers cannot hide catastrophic commands from the guard.
    for substitution in _extract_command_substitutions(command):
        check_command_safety(
            substitution,
            cwd=cwd,
            workspace_root=workspace_root,
            policy=policy,
            allowed_prefixes=allowed_prefixes,
            strict_allowlist=strict_allowlist,
            _depth=_depth + 1,
        )

    if strict_allowlist:
        syntax_reason = _disallowed_shell_syntax(command)
        if syntax_reason:
            raise command_blocked(syntax_reason)

    normalized = _replace_unquoted_newlines(command)
    try:
        tokens = _tokenize(normalized)
    except ValueError as exc:
        raise tool_error(f"Invalid command syntax: {exc}", exit_code=2) from exc
    if not tokens:
        raise tool_error("command must be a non-empty string.", exit_code=2)

    if strict_allowlist:
        if any(_is_shell_operator_token(token) for token in tokens):
            raise command_blocked(
                "shell chaining/redirection is not allowed when ALLOWED_CMD_PREFIXES is set."
            )
        if not any(
            len(tokens) >= len(prefix) and tokens[: len(prefix)] == list(prefix)
            for prefix in allowed_prefixes
        ):
            rendered = ", ".join(" ".join(prefix) for prefix in allowed_prefixes) or "(none configured)"
            raise command_blocked(f"command is not in ALLOWED_CMD_PREFIXES (allowed: {rendered}).")

    # Block sensitive paths named literally in command tokens (defense in depth).
    sensitive = policy.sensitive_reference_in_tokens(tokens, cwd=cwd)
    if sensitive:
        raise command_blocked(f"command references sensitive path {sensitive!r}.")

    for segment in _split_segments(tokens):
        resolved = _command_from_segment(segment)
        if resolved is None:
            continue
        base, args = resolved
        reason = _check_segment(
            base,
            args,
            cwd=cwd,
            workspace_root=workspace_root,
            raw_tokens=segment,
        )
        if reason:
            raise command_blocked(reason + ".")

        nested_commands: list[str] = []
        if base in _SHELL_COMMANDS:
            script = _shell_dash_c_script(args)
            if script:
                nested_commands.append(script)
        elif base == "eval" and len(args) > 1:
            nested_commands.append(" ".join(args[1:]))
        elif base == "xargs":
            inner_tokens = _xargs_command_tokens(args)
            if inner_tokens:
                nested_commands.append(shlex.join(inner_tokens))
        elif base == "find":
            for inner_tokens in _find_exec_commands(args):
                nested_commands.append(shlex.join(inner_tokens))

        for nested in nested_commands:
            check_command_safety(
                nested,
                cwd=cwd,
                workspace_root=workspace_root,
                policy=policy,
                allowed_prefixes=allowed_prefixes,
                strict_allowlist=strict_allowlist,
                _depth=_depth + 1,
            )
    return tokens


def _build_argv(command: str, tokens: Sequence[str], *, strict_allowlist: bool) -> list[str]:
    if strict_allowlist:
        return list(tokens)
    return ["/bin/bash", "-c", command]


def _terminate_process_group(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _run_process_limited(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout: int,
    max_chars: int,
) -> RawProcessResult:
    """Run argv in a new process group, capturing at most ``max_chars`` chars.

    A reader thread drains the pipe continuously (so the child never blocks on
    a full pipe) but retains only the first ``max_chars`` characters. Memory
    stays bounded even for commands that stream gigabytes.
    """
    proc = subprocess.Popen(
        list(argv),
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        start_new_session=True,
        env=dict(env),
    )
    chunks: list[str] = []
    kept_chars = 0
    total_chars = 0

    def _reader() -> None:
        nonlocal kept_chars, total_chars
        assert proc.stdout is not None
        try:
            while True:
                chunk = proc.stdout.read(4096)
                if not chunk:
                    break
                total_chars += len(chunk)
                if kept_chars < max_chars:
                    take = chunk[: max_chars - kept_chars]
                    if take:
                        chunks.append(take)
                        kept_chars += len(take)
        except (OSError, ValueError):
            pass

    reader = threading.Thread(target=_reader, name="mcp-output-reader", daemon=True)
    reader.start()
    timed_out = False
    try:
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate_process_group(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
            # Always SIGKILL the group: children may ignore SIGTERM after the
            # shell itself exits.
            _terminate_process_group(proc.pid, signal.SIGKILL)
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        exit_code = 124 if timed_out else int(proc.returncode if proc.returncode is not None else 1)
        if not timed_out and exit_code < 0:
            exit_code = 128 + abs(exit_code)
    finally:
        if proc.poll() is None:
            _terminate_process_group(proc.pid, signal.SIGKILL)
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        else:
            # Reap any background children left in the command's process group
            # so they cannot hold stdout open or outlive the tool call.
            _terminate_process_group(proc.pid, signal.SIGTERM)
        reader.join(timeout=2.0)
        if reader.is_alive() and proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
            reader.join(timeout=1.0)

    output = "".join(chunks)
    return RawProcessResult(
        output=output,
        total_chars=max(total_chars, len(output)),
        exit_code=exit_code,
        timed_out=timed_out,
    )


def format_bounded_output(raw: RawProcessResult, max_chars: int) -> str:
    """Append a clean truncation notice when the retained prefix is incomplete."""
    kept = raw.output
    if raw.total_chars <= len(kept):
        return kept
    cut = kept.rfind("\n")
    if cut >= max(0, int(len(kept) * 0.5)):
        kept = kept[:cut]
    omitted = max(0, raw.total_chars - len(kept))
    return (
        f"{kept.rstrip()}\n\n[truncated: {omitted:,} of {raw.total_chars:,} characters omitted; "
        f"limit {max_chars:,}]"
    )


class CommandPolicy:
    """Preflight checks + execution for the run_command MCP tool."""

    def __init__(
        self,
        *,
        workspace_root: Path,
        path_policy: WorkspacePolicy,
        allowed_prefixes: Sequence[str] = (),
        max_output_chars: int = 20_000,
    ):
        self.workspace_root = workspace_root.resolve()
        self.path_policy = path_policy
        self.allowed_prefix_display = tuple(allowed_prefixes)
        parsed: list[list[str]] = []
        for prefix in allowed_prefixes:
            try:
                parts = shlex.split(prefix, posix=True)
            except ValueError as exc:
                raise ValueError(f"Invalid ALLOWED_CMD_PREFIXES entry {prefix!r}: {exc}") from exc
            if parts:
                parsed.append(parts)
        self.allowed_prefixes: tuple[tuple[str, ...], ...] = tuple(tuple(p) for p in parsed)
        self.strict_allowlist = bool(self.allowed_prefixes)
        self.max_output_chars = max_output_chars

    def execute(self, command: str, *, cwd: Path, timeout_sec: int = DEFAULT_TIMEOUT_SEC) -> CommandResult:
        timeout = normalize_timeout(timeout_sec)
        tokens = check_command_safety(
            command,
            cwd=cwd,
            workspace_root=self.workspace_root,
            policy=self.path_policy,
            allowed_prefixes=self.allowed_prefixes,
            strict_allowlist=self.strict_allowlist,
        )
        argv = _build_argv(command, tokens, strict_allowlist=self.strict_allowlist)
        env = clean_environment()
        try:
            raw = _run_process_limited(
                argv,
                cwd=cwd,
                env=env,
                timeout=timeout,
                max_chars=self.max_output_chars,
            )
        except FileNotFoundError as exc:
            raise tool_error(f"Command executable not found: {exc}", exit_code=127) from exc
        except OSError as exc:
            raise tool_error(f"Failed to start command: {exc}", exit_code=126) from exc

        body = format_bounded_output(raw, self.max_output_chars)
        header = [f"exit_code: {raw.exit_code}"]
        if raw.timed_out:
            header.append(f"timed_out: true (limit {timeout}s; process group terminated)")
        if raw.was_truncated:
            header.append(f"output_truncated: true (limit {self.max_output_chars:,} chars)")
        if body.strip():
            text = "\n".join(header) + "\n--- output ---\n" + body
        else:
            text = "\n".join(header) + "\n(no output)"
        return CommandResult(text=text.rstrip("\n"), exit_code=raw.exit_code)


def capture_argv(
    argv: Sequence[str],
    *,
    cwd: Path,
    timeout: int = 30,
    max_output_chars: int = 20_000,
) -> tuple[int, str, bool]:
    """Run a trusted argv (e.g. git) without a shell and return (exit_code, text, truncated)."""
    raw = _run_process_limited(
        argv,
        cwd=cwd,
        env=clean_environment(),
        timeout=timeout,
        max_chars=max_output_chars,
    )
    text = format_bounded_output(raw, max_output_chars)
    if raw.timed_out and not text.strip():
        text = f"(timed out after {timeout}s; process group terminated)"
    return raw.exit_code, text, raw.was_truncated
