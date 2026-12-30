"""Structured, secret-redacting audit logging for every MCP tool call."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Mapping

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
SECRET_ASSIGN_RE = re.compile(
    r"(?i)((?:[A-Za-z0-9_]*(?:token|secret|password|passwd|api[_-]?key|access[_-]?key|authorization|client[_-]?secret)[A-Za-z0-9_]*)\s*[=:]\s*)([^\s'\";&|]+)"
)
SECRET_FLAG_RE = re.compile(
    r"(?i)(--?(?:token|secret|password|passwd|api[_-]?key|authorization)\s+)(\S+)"
)
URL_CREDENTIAL_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")

SENSITIVE_KEY_RE = re.compile(
    r"(?i)(token|secret|password|passwd|authorization|cookie|jwt|assertion|api[_-]?key|access[_-]?key|credential)"
)
CONTENT_KEYS = frozenset({"content", "old_text", "new_text"})
MAX_ARG_TEXT = 300


def sanitize_text(value: Any, *, max_chars: int = MAX_ARG_TEXT) -> Any:
    """Redact token-like material from a log value and bound its length."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if not isinstance(value, str):
        value = str(value)
    cleaned = JWT_RE.sub("[REDACTED_JWT]", value)
    cleaned = BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = URL_CREDENTIAL_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = SECRET_ASSIGN_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = SECRET_FLAG_RE.sub(r"\1[REDACTED]", cleaned)
    # Keep audit records single-line and compact.
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + f"...[+{len(cleaned) - max_chars} chars]"
    return cleaned


def sanitize_args(args: Mapping[str, Any]) -> dict[str, Any]:
    """Return a safe representation of tool arguments for logging."""
    safe: dict[str, Any] = {}
    for key, value in args.items():
        key_text = str(key)
        if key_text in CONTENT_KEYS:
            length = len(value) if isinstance(value, str) else len(str(value))
            safe[key_text] = f"<redacted: {length} chars>"
        elif SENSITIVE_KEY_RE.search(key_text):
            safe[key_text] = "<redacted>"
        elif isinstance(value, Mapping):
            safe[key_text] = sanitize_args(value)
        elif isinstance(value, (list, tuple)):
            safe[key_text] = [
                sanitize_args(item) if isinstance(item, Mapping) else sanitize_text(item)
                for item in value
            ]
        else:
            safe[key_text] = sanitize_text(value)
    return safe


class AuditLogger:
    """Writes JSONL audit records to stderr and a rotating local file."""

    def __init__(
        self,
        log_path: str | Path,
        *,
        max_bytes: int = 5 * 1024 * 1024,
        backup_count: int = 5,
        mirror_to_stderr: bool = True,
    ):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._logger = logging.getLogger(f"local_gemini_mcp.audit.{id(self)}")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        formatter = logging.Formatter("%(message)s")

        self._file_handler = RotatingFileHandler(
            self.log_path,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        self._file_handler.setFormatter(formatter)
        self._logger.addHandler(self._file_handler)
        self._stderr_handler: logging.Handler | None = None
        if mirror_to_stderr:
            self._stderr_handler = logging.StreamHandler()
            self._stderr_handler.setFormatter(formatter)
            self._logger.addHandler(self._stderr_handler)

    def record(
        self,
        *,
        tool: str,
        args: Mapping[str, Any],
        exit_code: int,
        duration_ms: float,
        status: str = "ok",
        error: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "event": "tool_call",
            "tool": tool,
            "args": sanitize_args(args),
            "exit_code": int(exit_code),
            "duration_ms": round(float(duration_ms), 2),
            "status": status,
        }
        if error:
            payload["error"] = sanitize_text(error, max_chars=300)
        self._logger.info(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
        return payload

    def close(self) -> None:
        for handler in list(self._logger.handlers):
            self._logger.removeHandler(handler)
            try:
                handler.close()
            except Exception:
                pass
