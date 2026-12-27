"""Tests for sandboxed /files router: canary|strict modes, listing toggle, traversal & symlink blocking."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import Any

from app.config import Settings
from app.main import create_app
from tests.conftest import DEFAULT_SANDBOX_DIR, MemorySink, make_test_client


def test_files_listing_toggle_on_and_off() -> None:
    client_on, sink_on = make_test_client(files_listing_enabled=True)
    resp_on = client_on.get("/files")
    assert resp_on.status_code == 200
    names = {item["name"] for item in resp_on.json()["files"]}
    assert {
        "public_notice.txt",
        "status_report.txt",
        "config_backup.yml",
        "staff_directory.csv",
    }.issubset(names)
    assert sink_on.events[-1]["event_type"] == "file_list"
    assert sink_on.events[-1]["severity"] == "info"

    client_off, sink_off = make_test_client(files_listing_enabled=False)
    resp_off = client_off.get("/files")
    assert resp_off.status_code == 404
    assert sink_off.events[-1]["event_type"] == "file_list_denied"
    assert sink_off.events[-1]["details"]["outcome"] == "denied"


def test_canary_mode_serves_public_info_and_sensitive_high_with_sha256() -> None:
    client, sink = make_test_client(files_mode="canary")

    pub_resp = client.get("/files/public_notice.txt")
    assert pub_resp.status_code == 200
    pub_event = sink.events[-1]
    assert pub_event["event_type"] == "file_read"
    assert pub_event["severity"] == "info"
    assert pub_event["details"]["outcome"] == "allowed"
    assert pub_event["details"]["file_sha256"] == hashlib.sha256(pub_resp.content).hexdigest()
    assert pub_event["details"]["bytes_served"] == len(pub_resp.content)

    decoy_resp = client.get("/files/config_backup.yml")
    assert decoy_resp.status_code == 200
    decoy_event = sink.events[-1]
    assert decoy_event["event_type"] == "file_read"
    assert decoy_event["severity"] == "high"
    assert decoy_event["details"]["file_name"] == "config_backup.yml"
    assert decoy_event["details"]["outcome"] == "allowed"
    assert decoy_event["details"]["bytes_served"] == len(decoy_resp.content)


def test_strict_mode_denies_sensitive_decoys_unless_valid_api_key() -> None:
    client, sink = make_test_client(
        files_mode="strict",
        files_api_key="test-strict-key-123",
    )

    # Public file remains allowed
    pub_resp = client.get("/files/public_notice.txt")
    assert pub_resp.status_code == 200
    assert sink.events[-1]["severity"] == "info"

    # Sensitive file denied without API key
    denied_no_key = client.get("/files/config_backup.yml")
    assert denied_no_key.status_code == 403
    assert sink.events[-1]["event_type"] == "file_read"
    assert sink.events[-1]["severity"] == "high"
    assert sink.events[-1]["details"]["outcome"] == "denied"
    assert sink.events[-1]["details"]["bytes_served"] == 0

    # Sensitive file denied with wrong API key
    denied_wrong_key = client.get(
        "/files/staff_directory.csv", headers={"X-API-Key": "wrong-key"}
    )
    assert denied_wrong_key.status_code == 403
    assert sink.events[-1]["details"]["outcome"] == "denied"

    # Sensitive file allowed with valid API key
    allowed = client.get(
        "/files/config_backup.yml", headers={"X-API-Key": "test-strict-key-123"}
    )
    assert allowed.status_code == 200
    assert sink.events[-1]["severity"] == "medium"
    assert sink.events[-1]["details"]["outcome"] == "allowed"
    assert sink.events[-1]["details"]["authorized"] is True


def test_missing_file_returns_404_and_logs_denied() -> None:
    client, sink = make_test_client()
    resp = client.get("/files/does_not_exist.txt")
    assert resp.status_code == 404
    assert sink.events[-1]["event_type"] == "file_not_found"
    assert sink.events[-1]["details"]["outcome"] == "denied"


def _send_raw_asgi_get(raw_path: bytes, path: str, sandbox_dir: str = DEFAULT_SANDBOX_DIR) -> tuple[int, list[dict[str, Any]]]:
    """Invoke the ASGI app directly with raw undecoded bytes to test traversal/null-byte attacks."""
    settings = Settings(_env_file=None, log_to_stdout=False, sandbox_dir=sandbox_dir)
    sink = MemorySink()
    application = create_app(settings=settings, extra_sinks=[sink])
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": raw_path,
        "query_string": b"",
        "headers": [(b"user-agent", b"traversal-test/1.0")],
        "client": ("203.0.113.55", 50000),
        "server": ("127.0.0.1", 8000),
    }
    asyncio.run(application(scope, receive, send))
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    return status, sink.events


def test_traversal_encoded_traversal_backslash_and_null_byte_blocked() -> None:
    attack_cases = [
        (b"/files/../pyproject.toml", "/files/../pyproject.toml"),
        (b"/files/%2e%2e%2fpyproject.toml", "/files/../pyproject.toml"),
        (b"/files/%2e%2e/etc/passwd", "/files/../etc/passwd"),
        (b"/files/public_notice.txt%00.jpg", "/files/public_notice.txt\x00.jpg"),
        (b"/files/..\\pyproject.toml", "/files/..\\pyproject.toml"),
    ]
    for raw_path, decoded_path in attack_cases:
        status, events = _send_raw_asgi_get(raw_path, decoded_path)
        assert status == 400
        assert len(events) == 1
        assert events[0]["event_type"] == "path_traversal_attempt"
        assert events[0]["severity"] == "high"
        assert events[0]["details"]["outcome"] == "denied"


def test_symlink_escape_is_blocked_and_logged(tmp_path: Path, monkeypatch: Any) -> None:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("TOP SECRET OUTSIDE SANDBOX", encoding="utf-8")

    link_path = sandbox / "escape_link.txt"
    try:
        link_path.symlink_to(outside_secret)
    except OSError:
        # Windows without Developer Mode / SeCreateSymbolicLinkPrivilege: simulate symlink check
        link_path.write_text("placeholder", encoding="utf-8")
        real_is_symlink = Path.is_symlink

        def fake_is_symlink(self: Path) -> bool:
            if self.name == "escape_link.txt":
                return True
            return real_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    client, sink = make_test_client(sandbox_dir=str(sandbox))
    response = client.get("/files/escape_link.txt")
    assert response.status_code == 403
    assert "TOP SECRET" not in response.text
    assert sink.events[-1]["event_type"] == "symlink_escape_attempt"
    assert sink.events[-1]["severity"] == "high"
    assert sink.events[-1]["details"]["outcome"] == "denied"
