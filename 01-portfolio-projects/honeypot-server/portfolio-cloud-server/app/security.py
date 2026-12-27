"""Defense-in-depth ASGI security middleware, IP resolution, and bounded rate/window trackers."""

from __future__ import annotations

from collections import OrderedDict, deque
import ipaddress
import json
import threading
import time
from typing import Any, Callable

from fastapi import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.config import IPNetwork, Settings
from app.logger import EventLogger, sanitize_string

STANDARD_HTTP_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"}
)

SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
    (b"cache-control", b"no-store"),
)

# Encoded traversal / separator patterns checked against undecoded ASGI raw_path
_ENCODED_TRAVERSAL_MARKERS = (
    b"%2e%2e",
    b"%2e.",
    b".%2e",
    b"%2f",
    b"%5c",
    b"%252e",
    b"%252f",
    b"%255c",
)


class _PayloadTooLargeError(Exception):
    """Internal control-flow exception raised when streamed request body exceeds limit."""


class SlidingWindowTracker:
    """Thread-safe, memory-bounded per-key sliding-window event counter."""

    def __init__(
        self,
        *,
        window_seconds: int,
        max_keys: int = 10_000,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._window_seconds = float(window_seconds)
        self._max_keys = max_keys
        self._clock = clock or time.monotonic
        self._events: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def _prune_key(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self._window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _evict_if_needed(self, now: float) -> None:
        while len(self._events) >= self._max_keys:
            oldest_key, oldest_bucket = self._events.popitem(last=False)
            self._prune_key(oldest_bucket, now)
            if oldest_bucket and len(self._events) < self._max_keys:
                # Key still had recent activity, but cap requires eviction
                break

    def record(self, key: str) -> tuple[int, int]:
        """Record an event for `key` and return (current_count, retry_after_seconds)."""
        now = self._clock()
        with self._lock:
            bucket = self._events.get(key)
            if bucket is None:
                self._evict_if_needed(now)
                bucket = deque()
                self._events[key] = bucket
            else:
                self._events.move_to_end(key)
                self._prune_key(bucket, now)

            bucket.append(now)
            retry_after = max(1, int(self._window_seconds - (now - bucket[0])) + 1)
            return len(bucket), retry_after

    def check_and_record(self, key: str, limit: int) -> tuple[bool, int, int]:
        """Allow and record up to `limit` events per window without growing bucket on rejected floods."""
        now = self._clock()
        with self._lock:
            bucket = self._events.get(key)
            if bucket is None:
                self._evict_if_needed(now)
                bucket = deque()
                self._events[key] = bucket
            else:
                self._events.move_to_end(key)
                self._prune_key(bucket, now)

            if len(bucket) >= limit:
                retry_after = max(1, int(self._window_seconds - (now - bucket[0])) + 1)
                return False, len(bucket) + 1, retry_after

            bucket.append(now)
            retry_after = max(1, int(self._window_seconds - (now - bucket[0])) + 1)
            return True, len(bucket), retry_after

    def count(self, key: str) -> int:
        """Return active event count for `key` within the current sliding window."""
        now = self._clock()
        with self._lock:
            bucket = self._events.get(key)
            if bucket is None:
                return 0
            self._prune_key(bucket, now)
            if not bucket:
                del self._events[key]
                return 0
            return len(bucket)


class LockoutTracker:
    """Thread-safe, memory-bounded IP lockout registry."""

    def __init__(
        self,
        *,
        max_keys: int = 10_000,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._max_keys = max_keys
        self._clock = clock or time.monotonic
        self._locked_until: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def set_lockout(self, key: str, duration_seconds: int) -> None:
        now = self._clock()
        with self._lock:
            if key not in self._locked_until and len(self._locked_until) >= self._max_keys:
                self._locked_until.popitem(last=False)
            self._locked_until[key] = now + float(duration_seconds)
            self._locked_until.move_to_end(key)

    def remaining_seconds(self, key: str) -> int:
        now = self._clock()
        with self._lock:
            expiry = self._locked_until.get(key)
            if expiry is None:
                return 0
            remaining = expiry - now
            if remaining <= 0:
                del self._locked_until[key]
                return 0
            return max(1, int(remaining) + 1)


def _is_trusted_ip(ip_str: str, trusted_networks: tuple[IPNetwork, ...]) -> bool:
    if not trusted_networks:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in network for network in trusted_networks)


def _get_header(scope: Scope, target: bytes) -> str:
    for name, value in scope.get("headers", ()):
        if name.lower() == target:
            return value.decode("latin-1", errors="replace")
    return ""


def resolve_client_ip(
    scope: Scope, trusted_networks: tuple[IPNetwork, ...]
) -> str:
    """Resolve real client IP, honoring X-Forwarded-For only from trusted proxies."""
    client = scope.get("client")
    peer_ip = client[0] if client and client[0] else "unknown"

    if not trusted_networks or not _is_trusted_ip(peer_ip, trusted_networks):
        return sanitize_string(peer_ip, max_length=64)

    xff = _get_header(scope, b"x-forwarded-for")
    if not xff:
        return sanitize_string(peer_ip, max_length=64)

    hops = [part.strip() for part in xff.split(",") if part.strip()]
    for hop in reversed(hops):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            continue
        if not _is_trusted_ip(hop, trusted_networks):
            return sanitize_string(hop, max_length=64)

    return sanitize_string(peer_ip, max_length=64)


def get_client_ip(request: Request) -> str:
    """Retrieve the middleware-resolved client IP from a FastAPI Request."""
    cached = getattr(request.state, "client_ip", None)
    if isinstance(cached, str) and cached:
        return cached
    settings: Settings = request.app.state.settings
    return resolve_client_ip(request.scope, settings.trusted_proxy_networks)


def detect_raw_path_attack(raw_path: bytes, decoded_path: str = "") -> str | None:
    """Detect path traversal, encoded separators, backslashes, or null bytes."""
    lower_raw = raw_path.lower()
    if b"\x00" in raw_path or b"%00" in lower_raw or "\x00" in decoded_path:
        return "null_byte"
    if b"\\" in raw_path or "\\" in decoded_path:
        return "backslash_path"
    for marker in _ENCODED_TRAVERSAL_MARKERS:
        if marker in lower_raw:
            return "encoded_traversal"

    raw_str = raw_path.decode("latin-1", errors="replace")
    for candidate in (raw_str, decoded_path):
        segments = candidate.split("/")
        if ".." in segments:
            return "dot_dot_traversal"
    return None


def _build_json_response_headers(
    body: bytes, extra_headers: list[tuple[bytes, bytes]] | None = None
) -> list[tuple[bytes, bytes]]:
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        *SECURITY_HEADERS,
    ]
    if extra_headers:
        headers.extend(extra_headers)
    return headers


async def _send_json_error(
    send: Send,
    status_code: int,
    detail: str,
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps({"detail": detail}, separators=(",", ":")).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": _build_json_response_headers(body, extra_headers),
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


class SecurityMiddleware:
    """Pure ASGI defense-in-depth middleware: headers, IP trust, raw-path guard, rate & body limits."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        settings: Settings,
        event_logger: EventLogger,
        rate_limiter: SlidingWindowTracker,
    ) -> None:
        self.app = app
        self.settings = settings
        self.event_logger = event_logger
        self.rate_limiter = rate_limiter

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        client_ip = resolve_client_ip(scope, self.settings.trusted_proxy_networks)
        scope.setdefault("state", {})["client_ip"] = client_ip

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        raw_path: bytes = scope.get("raw_path") or path.encode("latin-1", errors="replace")
        user_agent = _get_header(scope, b"user-agent") or "-"

        # 1. Raw-path traversal / null-byte guard (catches attacks before routing normalizes them)
        attack_reason = detect_raw_path_attack(raw_path, path)
        if attack_reason is not None:
            raw_display = sanitize_string(raw_path.decode("latin-1", errors="replace"))
            self.event_logger.emit_event(
                event_type="path_traversal_attempt",
                severity="high",
                src_ip=client_ip,
                method=method,
                path=raw_display,
                status_code=400,
                user_agent=user_agent,
                details={
                    "reason": attack_reason,
                    "outcome": "denied",
                },
            )
            await _send_json_error(send, 400, "Invalid request path")
            return

        # 2. Unusual / legacy HTTP method guard
        if method not in STANDARD_HTTP_METHODS:
            self.event_logger.emit_event(
                event_type="unusual_http_method",
                severity="high",
                src_ip=client_ip,
                method=method,
                path=path,
                status_code=405,
                user_agent=user_agent,
                details={"outcome": "denied"},
            )
            await _send_json_error(
                send,
                405,
                "Method not allowed",
                extra_headers=[(b"allow", b"GET, POST, HEAD, OPTIONS")],
            )
            return

        # 3. Per-IP sliding-window rate limiter (quietly skips GET/HEAD /healthz)
        if not (path == "/healthz" and method in {"GET", "HEAD"}):
            allowed, count, retry_after = self.rate_limiter.check_and_record(
                client_ip, self.settings.rate_limit_requests
            )
            if not allowed:
                self.event_logger.emit_event(
                    event_type="rate_limit_exceeded",
                    severity="medium",
                    src_ip=client_ip,
                    method=method,
                    path=path,
                    status_code=429,
                    user_agent=user_agent,
                    details={
                        "request_count": count,
                        "limit": self.settings.rate_limit_requests,
                        "window_seconds": self.settings.rate_limit_window_seconds,
                        "retry_after_seconds": retry_after,
                        "outcome": "denied",
                    },
                )
                await _send_json_error(
                    send,
                    429,
                    "Too many requests",
                    extra_headers=[(b"retry-after", str(retry_after).encode("ascii"))],
                )
                return

        # 4. Fast-path Content-Length check
        content_length_raw = _get_header(scope, b"content-length").strip()
        if content_length_raw:
            try:
                content_length = int(content_length_raw)
            except ValueError:
                self.event_logger.emit_event(
                    event_type="invalid_content_length",
                    severity="medium",
                    src_ip=client_ip,
                    method=method,
                    path=path,
                    status_code=400,
                    user_agent=user_agent,
                    details={"outcome": "denied"},
                )
                await _send_json_error(send, 400, "Invalid Content-Length header")
                return

            if content_length < 0:
                await _send_json_error(send, 400, "Invalid Content-Length header")
                return

            if content_length > self.settings.max_body_bytes:
                self.event_logger.emit_event(
                    event_type="payload_too_large",
                    severity="medium",
                    src_ip=client_ip,
                    method=method,
                    path=path,
                    status_code=413,
                    user_agent=user_agent,
                    details={
                        "content_length": content_length,
                        "max_body_bytes": self.settings.max_body_bytes,
                        "outcome": "denied",
                    },
                )
                await _send_json_error(send, 413, "Request body too large")
                return

        # 5. Streaming body byte-count wrapper + security header injection on response
        bytes_received = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal bytes_received
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                bytes_received += len(chunk)
                if bytes_received > self.settings.max_body_bytes:
                    raise _PayloadTooLargeError
            return message

        async def send_with_security_headers(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                existing_headers = list(message.get("headers", []))
                existing_names = {k.lower() for k, _ in existing_headers}
                for header_name, header_value in SECURITY_HEADERS:
                    if header_name not in existing_names:
                        existing_headers.append((header_name, header_value))
                message = {**message, "headers": existing_headers}
            await send(message)

        try:
            await self.app(scope, limited_receive, send_with_security_headers)
        except _PayloadTooLargeError:
            self.event_logger.emit_event(
                event_type="payload_too_large",
                severity="medium",
                src_ip=client_ip,
                method=method,
                path=path,
                status_code=413,
                user_agent=user_agent,
                details={
                    "bytes_received": bytes_received,
                    "max_body_bytes": self.settings.max_body_bytes,
                    "outcome": "denied",
                },
            )
            if not response_started:
                await _send_json_error(send, 413, "Request body too large")
