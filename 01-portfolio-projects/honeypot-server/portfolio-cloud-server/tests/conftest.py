"""Shared pytest fixtures and in-memory SIEM JSONL sink for isolated tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SANDBOX_DIR = str(REPO_ROOT / "sandbox_files")


class MemorySink:
    """In-memory LogSink capturing raw JSONL payloads and parsed event dicts."""

    def __init__(self) -> None:
        self.raw_lines: list[str] = []
        self.events: list[dict[str, Any]] = []
        self.closed: bool = False

    def emit(self, payload: str) -> None:
        self.raw_lines.append(payload)
        self.events.append(json.loads(payload))

    def close(self) -> None:
        self.closed = True


def make_test_client(**setting_overrides: Any) -> tuple[TestClient, MemorySink]:
    """Build an isolated FastAPI TestClient and MemorySink without reading local .env."""
    defaults: dict[str, Any] = {
        "log_to_stdout": False,
        "log_file_path": "",
        "sandbox_dir": DEFAULT_SANDBOX_DIR,
    }
    defaults.update(setting_overrides)
    settings = Settings(_env_file=None, **defaults)
    sink = MemorySink()
    application = create_app(settings=settings, extra_sinks=[sink])
    return TestClient(application), sink
