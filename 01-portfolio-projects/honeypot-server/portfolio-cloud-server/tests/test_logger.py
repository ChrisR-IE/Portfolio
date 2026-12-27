"""Tests for SIEM JSONL formatting, pluggable sinks, file rotation, and log sanitization."""

from __future__ import annotations

import io
import json
from pathlib import Path

from app.logger import EventLogger, RotatingFileSink, StdoutSink, sanitize_string


def test_stdout_sink_emits_valid_single_line_jsonl_with_required_schema() -> None:
    buffer = io.StringIO()
    logger = EventLogger(sinks=[StdoutSink(stream=buffer)])

    logger.emit_event(
        event_type="file_read",
        severity="high",
        src_ip="203.0.113.42",
        method="get",
        path="/files/config_backup.yml",
        status_code=200,
        user_agent="curl/8.5.0",
        details={
            "file_name": "config_backup.yml",
            "file_sha256": "abc123",
            "bytes_served": 148,
            "outcome": "allowed",
        },
    )

    lines = buffer.getvalue().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert set(parsed.keys()) == {
        "timestamp",
        "event_type",
        "severity",
        "src_ip",
        "method",
        "path",
        "status_code",
        "user_agent",
        "details",
    }
    assert parsed["timestamp"].endswith("Z")
    assert parsed["method"] == "GET"
    assert parsed["details"]["outcome"] == "allowed"


def test_rotating_file_sink_and_pluggable_sink_registration(tmp_path: Path) -> None:
    log_file = tmp_path / "logs" / "security.jsonl"
    captured: list[str] = []

    class CustomSIEMSink:
        def emit(self, payload: str) -> None:
            captured.append(payload)

        def close(self) -> None:
            return None

    file_sink = RotatingFileSink(log_file, max_bytes=4096, backup_count=2)
    logger = EventLogger(sinks=[file_sink])
    logger.register_sink(CustomSIEMSink())

    logger.emit_event(
        event_type="recon_probe",
        severity="high",
        src_ip="198.51.100.7",
        method="GET",
        path="/.env",
        status_code=404,
        user_agent="scanner/1.0",
        details={"probe_category": "env_secret_probe"},
    )
    logger.close()

    disk_lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(disk_lines) == 1
    assert len(captured) == 1
    assert json.loads(disk_lines[0])["event_type"] == "recon_probe"
    assert json.loads(captured[0])["src_ip"] == "198.51.100.7"


def test_control_character_and_ansi_sanitization_blocks_log_injection() -> None:
    malicious = 'curl/8.5\r\n{"forged":true}\x00\x1b[31mRED\x1b[0m'
    cleaned = sanitize_string(malicious)
    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert "\x00" not in cleaned
    assert "\x1b" not in cleaned

    buffer = io.StringIO()
    logger = EventLogger(sinks=[StdoutSink(stream=buffer)])
    logger.emit_event(
        event_type="test_event",
        severity="info",
        src_ip="127.0.0.1",
        method="GET",
        path="/test",
        status_code=200,
        user_agent=malicious,
        details={"note": "line1\nline2\r\n"},
    )
    raw_lines = buffer.getvalue().splitlines()
    assert len(raw_lines) == 1
    parsed = json.loads(raw_lines[0])
    assert "\n" not in parsed["user_agent"]
    assert "\r" not in parsed["details"]["note"]
