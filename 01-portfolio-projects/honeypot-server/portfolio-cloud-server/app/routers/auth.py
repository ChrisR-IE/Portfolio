"""Monitored /login router for unauthorized auth and brute-force detection (no demo accounts)."""

from __future__ import annotations

import json

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.config import Settings
from app.logger import EventLogger, Severity, sanitize_string
from app.security import LockoutTracker, SlidingWindowTracker, get_client_ip

router = APIRouter(tags=["auth"])


def _log_malformed(
    *,
    event_logger: EventLogger,
    src_ip: str,
    request: Request,
    reason: str,
    payload_type: str,
) -> JSONResponse:
    event_logger.emit_event(
        event_type="auth_malformed_payload",
        severity="medium",
        src_ip=src_ip,
        method=request.method,
        path=request.url.path,
        status_code=400,
        user_agent=request.headers.get("user-agent"),
        details={
            "reason": reason,
            "payload_type": payload_type,
            "outcome": "denied",
        },
    )
    return JSONResponse(status_code=400, content={"detail": "Invalid login payload"})


@router.post("/login")
async def login(request: Request) -> JSONResponse:
    """Reject all unauthorized logins while safely logging usernames and brute-force bursts.

    Plaintext passwords and raw request bodies are never logged.
    """
    settings: Settings = request.app.state.settings
    event_logger: EventLogger = request.app.state.event_logger
    failure_tracker: SlidingWindowTracker = request.app.state.auth_failure_tracker
    lockout_tracker: LockoutTracker = request.app.state.auth_lockout_tracker

    src_ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent")

    # 1. Enforce active lockout in lockout mode before doing any payload work
    if settings.auth_mode == "lockout":
        remaining = lockout_tracker.remaining_seconds(src_ip)
        if remaining > 0:
            event_logger.emit_event(
                event_type="auth_locked_out",
                severity="high",
                src_ip=src_ip,
                method=request.method,
                path=request.url.path,
                status_code=429,
                user_agent=user_agent,
                details={
                    "retry_after_seconds": remaining,
                    "mode": "lockout",
                    "outcome": "denied",
                },
            )
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many failed login attempts"},
                headers={"Retry-After": str(remaining)},
            )

    # 2. Safely parse JSON object payloads without crashing on malformed/non-object input
    raw_body = await request.body()
    if not raw_body:
        return _log_malformed(
            event_logger=event_logger,
            src_ip=src_ip,
            request=request,
            reason="empty_body",
            payload_type="empty",
        )

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _log_malformed(
            event_logger=event_logger,
            src_ip=src_ip,
            request=request,
            reason="invalid_json",
            payload_type="unparseable",
        )

    if not isinstance(payload, dict):
        return _log_malformed(
            event_logger=event_logger,
            src_ip=src_ip,
            request=request,
            reason="non_object_json",
            payload_type=type(payload).__name__,
        )

    username_raw = payload.get("username")
    password_raw = payload.get("password")
    if not isinstance(username_raw, str) or not username_raw.strip():
        return _log_malformed(
            event_logger=event_logger,
            src_ip=src_ip,
            request=request,
            reason="invalid_username_field",
            payload_type=type(username_raw).__name__,
        )
    if not isinstance(password_raw, str):
        return _log_malformed(
            event_logger=event_logger,
            src_ip=src_ip,
            request=request,
            reason="invalid_password_field",
            payload_type=type(password_raw).__name__,
        )

    # Never store or log password content; only record sanitized username + presence bool
    username = sanitize_string(username_raw.strip(), max_length=128)
    password_present = len(password_raw) > 0

    # 3. Record failure and evaluate brute-force threshold
    failure_count, _ = failure_tracker.record(src_ip)
    threshold = settings.auth_brute_force_threshold

    if failure_count >= threshold:
        severity: Severity = "critical" if failure_count >= threshold * 2 else "high"
        if settings.auth_mode == "lockout":
            lockout_tracker.set_lockout(src_ip, settings.auth_lockout_seconds)
            event_logger.emit_event(
                event_type="brute_force_detected",
                severity=severity,
                src_ip=src_ip,
                method=request.method,
                path=request.url.path,
                status_code=429,
                user_agent=user_agent,
                details={
                    "username": username,
                    "password_present": password_present,
                    "failure_count": failure_count,
                    "threshold": threshold,
                    "window_seconds": settings.auth_brute_force_window_seconds,
                    "lockout_seconds": settings.auth_lockout_seconds,
                    "mode": "lockout",
                    "outcome": "denied",
                },
            )
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many failed login attempts"},
                headers={"Retry-After": str(settings.auth_lockout_seconds)},
            )

        event_logger.emit_event(
            event_type="brute_force_detected",
            severity=severity,
            src_ip=src_ip,
            method=request.method,
            path=request.url.path,
            status_code=401,
            user_agent=user_agent,
            details={
                "username": username,
                "password_present": password_present,
                "failure_count": failure_count,
                "threshold": threshold,
                "window_seconds": settings.auth_brute_force_window_seconds,
                "mode": "honeypot",
                "outcome": "denied",
            },
        )
        return JSONResponse(status_code=401, content={"detail": "Invalid credentials"})

    event_logger.emit_event(
        event_type="auth_failure",
        severity="medium",
        src_ip=src_ip,
        method=request.method,
        path=request.url.path,
        status_code=401,
        user_agent=user_agent,
        details={
            "username": username,
            "password_present": password_present,
            "failure_count": failure_count,
            "mode": settings.auth_mode,
            "outcome": "denied",
        },
    )
    return JSONResponse(status_code=401, content={"detail": "Invalid credentials"})
