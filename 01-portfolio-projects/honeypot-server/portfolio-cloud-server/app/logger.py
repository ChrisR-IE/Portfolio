"""Pluggable SIEM-ready JSONL structured event logger."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import re
import sys
import threading
from typing import Any, Literal, Protocol

from app.config import Settings

Severity = Literal["info", "low", "medium", "high", "critical"]

# Matches ANSI escape sequences and C0/C1 control characters (including CR, LF, NUL)
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_string(value: str, max_length: int = 512) -> str:
    """Strip ANSI escapes and replace control chars to prevent log injection."""
    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = cleaned.replace("\x00", "")
    cleaned = _CONTROL_CHARS_RE.sub(" ", cleaned)
    if len(cleaned) > max_length:
        return f"{cleaned[:max_length]}...[truncated]"
    return cleaned


def sanitize_details(value: Any, *, max_depth: int = 4) -> Any:
    """Recursively sanitize nested details payloads for safe JSONL emission."""
    if max_depth <= 0:
        return "[depth-limit]"
    if isinstance(value, str):
        return sanitize_string(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, dict):
        return {
            sanitize_string(str(k), max_length=128): sanitize_details(
                v, max_depth=max_depth - 1
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [
            sanitize_details(item, max_depth=max_depth - 1)
            for item in list(value)[:64]
        ]
    return sanitize_string(str(value))


class LogSink(Protocol):
    """Interface for pluggable SIEM / log output destinations."""

    def emit(self, payload: str) -> None:
        """Write a single serialized JSONL event line."""

    def close(self) -> None:
        """Release any held file handles or network connections."""


class StdoutSink:
    """Thread-safe JSONL sink writing directly to stdout (Docker/CloudWatch friendly)."""

    def __init__(self, stream: Any | None = None) -> None:
        self._stream = stream if stream is not None else sys.stdout
        self._lock = threading.Lock()

    def emit(self, payload: str) -> None:
        with self._lock:
            self._stream.write(payload + "\n")
            self._stream.flush()

    def close(self) -> None:
        return None


class RotatingFileSink:
    """Thread-safe rotating JSONL file sink for CloudWatch Agent, Splunk, or Wazuh."""

    def __init__(
        self,
        file_path: str | Path,
        *,
        max_bytes: int = 10_485_760,
        backup_count: int = 5,
    ) -> None:
        target = Path(file_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        self._handler = RotatingFileHandler(
            filename=str(target),
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        self._handler.setFormatter(logging.Formatter("%(message)s"))
        self._lock = threading.Lock()

    def emit(self, payload: str) -> None:
        record = logging.LogRecord(
            name="security.jsonl",
            level=logging.INFO,
            pathname="",
            lineno=0,
            msg=payload,
            args=(),
            exc_info=None,
        )
        with self._lock:
            self._handler.emit(record)

    def close(self) -> None:
        with self._lock:
            self._handler.close()


class EventLogger:
    """Emits schema-consistent SIEM JSONL events across one or more registered sinks."""

    def __init__(self, sinks: list[LogSink] | None = None) -> None:
        self._sinks: list[LogSink] = list(sinks) if sinks else []
        self._lock = threading.Lock()

    def register_sink(self, sink: LogSink) -> None:
        """Attach an additional pluggable SIEM sink at startup or in tests."""
        with self._lock:
            self._sinks.append(sink)

    def emit_event(
        self,
        *,
        event_type: str,
        severity: Severity,
        src_ip: str,
        method: str,
        path: str,
        status_code: int,
        user_agent: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build, sanitize, serialize, and dispatch one SIEM JSONL security event."""
        event: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event_type": sanitize_string(event_type, max_length=128),
            "severity": severity,
            "src_ip": sanitize_string(src_ip or "unknown", max_length=64),
            "method": sanitize_string(method.upper(), max_length=16),
            "path": sanitize_string(path, max_length=512),
            "status_code": int(status_code),
            "user_agent": sanitize_string(user_agent or "-", max_length=256),
            "details": sanitize_details(details or {}),
        }
        payload = json.dumps(event, separators=(",", ":"), ensure_ascii=True)

        with self._lock:
            sinks = tuple(self._sinks)

        for sink in sinks:
            try:
                sink.emit(payload)
            except Exception as exc:  # pragma: no cover - defensive fallback
                sys.stderr.write(
                    f"EventLogger sink error ({type(sink).__name__}): {exc}\n"
                )
        return event

    def close(self) -> None:
        """Close all registered sinks cleanly."""
        with self._lock:
            sinks = tuple(self._sinks)
        for sink in sinks:
            try:
                sink.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass


def build_event_logger(
    settings: Settings, extra_sinks: list[LogSink] | None = None
) -> EventLogger:
    """Create an EventLogger configured from Settings plus any optional extra sinks."""
    sinks: list[LogSink] = []
    if settings.log_to_stdout:
        sinks.append(StdoutSink())
    if settings.log_file_path.strip():
        sinks.append(
            RotatingFileSink(
                settings.log_file_path.strip(),
                max_bytes=settings.log_file_max_bytes,
                backup_count=settings.log_file_backup_count,
            )
        )
    if extra_sinks:
        sinks.extend(extra_sinks)
    return EventLogger(sinks=sinks)
