"""Tests for security headers, body limits, rate limiting, trusted proxies, and method guards."""

from __future__ import annotations

import asyncio
from typing import Any

from app.config import Settings
from app.main import create_app
from app.security import resolve_client_ip
from tests.conftest import MemorySink, make_test_client


def test_security_headers_attached_to_responses() -> None:
    client, _ = make_test_client()
    for path in ("/healthz", "/", "/files/public_notice.txt", "/unknown-path"):
        response = client.get(path)
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "default-src 'none'" in response.headers["content-security-policy"]
        assert response.headers["cache-control"] == "no-store"


def test_body_size_limit_blocks_large_content_length() -> None:
    client, sink = make_test_client(max_body_bytes=512)
    oversized = b'{"username":"a","password":"' + b"x" * 1024 + b'"}'
    response = client.post(
        "/login",
        content=oversized,
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413
    assert sink.events[-1]["event_type"] == "payload_too_large"
    assert sink.events[-1]["severity"] == "medium"


def test_body_size_limit_blocks_streamed_chunked_payload_without_content_length() -> None:
    settings = Settings(_env_file=None, log_to_stdout=False, max_body_bytes=256)
    sink = MemorySink()
    application = create_app(settings=settings, extra_sinks=[sink])

    chunks = [b"a" * 150, b"b" * 150]
    sent_messages: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        if chunks:
            return {"type": "http.request", "body": chunks.pop(0), "more_body": bool(chunks)}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent_messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/login",
        "raw_path": b"/login",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json")],
        "client": ("198.51.100.10", 54321),
        "server": ("127.0.0.1", 8000),
    }

    asyncio.run(application(scope, receive, send))
    start_msg = next(m for m in sent_messages if m["type"] == "http.response.start")
    assert start_msg["status"] == 413
    assert sink.events[-1]["event_type"] == "payload_too_large"


def test_per_ip_rate_limiting_and_healthz_exemption() -> None:
    client, sink = make_test_client(rate_limit_requests=3, rate_limit_window_seconds=60)
    assert client.get("/").status_code == 200
    assert client.get("/").status_code == 200
    assert client.get("/").status_code == 200

    throttled = client.get("/")
    assert throttled.status_code == 429
    assert "retry-after" in throttled.headers
    assert sink.events[-1]["event_type"] == "rate_limit_exceeded"
    assert sink.events[-1]["severity"] == "medium"

    # /healthz remains reachable and quiet even while IP is rate-limited
    assert client.get("/healthz").status_code == 200


def test_trusted_proxies_prevents_xff_spoofing_and_honors_known_proxy() -> None:
    spoof_scope = {
        "client": ("203.0.113.99", 40000),
        "headers": [(b"x-forwarded-for", b"198.51.100.1")],
    }
    # Default: no trusted proxies -> ignore X-Forwarded-For
    no_proxy_cfg = Settings(_env_file=None, trusted_proxies="")
    assert resolve_client_ip(spoof_scope, no_proxy_cfg.trusted_proxy_networks) == "203.0.113.99"

    # Behind trusted ALB/Nginx CIDR -> extract real client right-to-left
    proxy_cfg = Settings(_env_file=None, trusted_proxies="10.0.0.0/8,127.0.0.1")
    proxied_scope = {
        "client": ("10.0.1.5", 40000),
        "headers": [(b"x-forwarded-for", b"1.1.1.1, 198.51.100.42, 10.0.1.2")],
    }
    assert (
        resolve_client_ip(proxied_scope, proxy_cfg.trusted_proxy_networks)
        == "198.51.100.42"
    )


def test_unusual_http_method_blocked_and_logged() -> None:
    client, sink = make_test_client()
    response = client.request("TRACE", "/files/public_notice.txt")
    assert response.status_code == 405
    assert sink.events[-1]["event_type"] == "unusual_http_method"
    assert sink.events[-1]["severity"] == "high"
    assert sink.events[-1]["method"] == "TRACE"
