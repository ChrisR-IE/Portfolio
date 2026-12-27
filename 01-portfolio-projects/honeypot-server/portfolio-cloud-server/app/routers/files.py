"""Sandboxed decoy/sample file router with canary|strict modes and traversal protection."""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from app.config import Settings
from app.logger import EventLogger, Severity
from app.security import detect_raw_path_attack, get_client_ip

router = APIRouter(prefix="/files", tags=["files"])

_SAFE_MEDIA_TYPES: dict[str, str] = {
    ".txt": "text/plain; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".yml": "text/plain; charset=utf-8",
    ".yaml": "text/plain; charset=utf-8",
    ".json": "application/json",
}


def _read_regular_file_no_follow(path: Path) -> bytes:
    """Read a regular file while refusing to follow symlinks."""
    if path.is_symlink():
        raise PermissionError("Symlink access is blocked")

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY

    fd = os.open(str(path), flags)
    try:
        handle = os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise
    with handle:
        return handle.read()


def _validate_filename(raw_path: bytes, filename: str) -> str | None:
    """Return a denial reason if filename is unsafe, otherwise None."""
    if not filename or filename in (".", ".."):
        return "invalid_filename"
    raw_attack = detect_raw_path_attack(raw_path, filename)
    if raw_attack is not None:
        return raw_attack
    if "/" in filename or "\\" in filename or "\x00" in filename:
        return "path_separator_blocked"
    if Path(filename).name != filename:
        return "invalid_filename"
    return None


@router.get("")
@router.get("/")
async def list_files(request: Request) -> JSONResponse:
    """Optionally expose the synthetic sandbox file inventory."""
    settings: Settings = request.app.state.settings
    event_logger: EventLogger = request.app.state.event_logger
    src_ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent")

    if not settings.files_listing_enabled:
        event_logger.emit_event(
            event_type="file_list_denied",
            severity="low",
            src_ip=src_ip,
            method=request.method,
            path=request.url.path,
            status_code=404,
            user_agent=user_agent,
            details={"reason": "listing_disabled", "outcome": "denied"},
        )
        return JSONResponse(status_code=404, content={"detail": "Not found"})

    sandbox_root = settings.sandbox_path
    entries: list[dict[str, object]] = []
    if sandbox_root.is_dir():
        for child in sorted(sandbox_root.iterdir(), key=lambda p: p.name):
            if child.is_symlink() or not child.is_file():
                continue
            entries.append({"name": child.name, "size_bytes": child.stat().st_size})

    event_logger.emit_event(
        event_type="file_list",
        severity="info",
        src_ip=src_ip,
        method=request.method,
        path=request.url.path,
        status_code=200,
        user_agent=user_agent,
        details={"file_count": len(entries), "outcome": "allowed"},
    )
    return JSONResponse(status_code=200, content={"files": entries})


@router.get("/{filename:path}")
async def read_sandbox_file(filename: str, request: Request) -> Response:
    """Serve or deny synthetic files from sandbox_files/ with full SIEM telemetry."""
    settings: Settings = request.app.state.settings
    event_logger: EventLogger = request.app.state.event_logger
    src_ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent")
    raw_path: bytes = request.scope.get("raw_path") or request.url.path.encode(
        "latin-1", errors="replace"
    )

    # 1. Strict filename & traversal checks (defense-in-depth beyond ASGI middleware)
    denial_reason = _validate_filename(raw_path, filename)
    if denial_reason is not None:
        event_logger.emit_event(
            event_type="path_traversal_attempt",
            severity="high",
            src_ip=src_ip,
            method=request.method,
            path=request.url.path,
            status_code=400,
            user_agent=user_agent,
            details={
                "file_name": filename,
                "reason": denial_reason,
                "bytes_served": 0,
                "outcome": "denied",
            },
        )
        return JSONResponse(status_code=400, content={"detail": "Invalid filename"})

    sandbox_root = settings.sandbox_path
    candidate = sandbox_root / filename

    # 2. Block symlinks and any path escaping the sandbox directory
    if candidate.is_symlink():
        event_logger.emit_event(
            event_type="symlink_escape_attempt",
            severity="high",
            src_ip=src_ip,
            method=request.method,
            path=request.url.path,
            status_code=403,
            user_agent=user_agent,
            details={
                "file_name": filename,
                "reason": "symlink_blocked",
                "bytes_served": 0,
                "outcome": "denied",
            },
        )
        return JSONResponse(status_code=403, content={"detail": "Access denied"})

    resolved = candidate.resolve(strict=False)
    if resolved.parent != sandbox_root or not resolved.is_relative_to(sandbox_root):
        event_logger.emit_event(
            event_type="path_traversal_attempt",
            severity="high",
            src_ip=src_ip,
            method=request.method,
            path=request.url.path,
            status_code=403,
            user_agent=user_agent,
            details={
                "file_name": filename,
                "reason": "sandbox_escape",
                "bytes_served": 0,
                "outcome": "denied",
            },
        )
        return JSONResponse(status_code=403, content={"detail": "Access denied"})

    # 3. Handle missing non-malicious files
    if not candidate.exists() or not candidate.is_file():
        event_logger.emit_event(
            event_type="file_not_found",
            severity="low",
            src_ip=src_ip,
            method=request.method,
            path=request.url.path,
            status_code=404,
            user_agent=user_agent,
            details={
                "file_name": filename,
                "bytes_served": 0,
                "outcome": "denied",
            },
        )
        return JSONResponse(status_code=404, content={"detail": "File not found"})

    # 4. Read safely without following symlinks and compute integrity digest
    try:
        content = _read_regular_file_no_follow(candidate)
    except OSError:
        event_logger.emit_event(
            event_type="symlink_escape_attempt",
            severity="high",
            src_ip=src_ip,
            method=request.method,
            path=request.url.path,
            status_code=403,
            user_agent=user_agent,
            details={
                "file_name": filename,
                "reason": "open_blocked",
                "bytes_served": 0,
                "outcome": "denied",
            },
        )
        return JSONResponse(status_code=403, content={"detail": "Access denied"})

    file_sha256 = hashlib.sha256(content).hexdigest()
    bytes_served = len(content)
    is_sensitive = filename.lower() in settings.sensitive_file_set
    media_type = _SAFE_MEDIA_TYPES.get(
        candidate.suffix.lower(), "application/octet-stream"
    )

    # 5. Enforce canary vs strict mode
    if settings.files_mode == "strict" and is_sensitive:
        provided_key = request.headers.get("x-api-key", "")
        expected_key = settings.files_api_key
        is_authorized = bool(expected_key) and hmac.compare_digest(
            provided_key, expected_key
        )
        if not is_authorized:
            event_logger.emit_event(
                event_type="file_read",
                severity="high",
                src_ip=src_ip,
                method=request.method,
                path=request.url.path,
                status_code=403,
                user_agent=user_agent,
                details={
                    "file_name": filename,
                    "file_sha256": file_sha256,
                    "bytes_served": 0,
                    "outcome": "denied",
                    "mode": "strict",
                    "reason": "unauthorized_sensitive_file",
                },
            )
            return JSONResponse(status_code=403, content={"detail": "Access denied"})

        event_logger.emit_event(
            event_type="file_read",
            severity="medium",
            src_ip=src_ip,
            method=request.method,
            path=request.url.path,
            status_code=200,
            user_agent=user_agent,
            details={
                "file_name": filename,
                "file_sha256": file_sha256,
                "bytes_served": bytes_served,
                "outcome": "allowed",
                "mode": "strict",
                "authorized": True,
            },
        )
        return Response(content=content, status_code=200, media_type=media_type)

    severity: Severity = "high" if is_sensitive else "info"
    event_logger.emit_event(
        event_type="file_read",
        severity=severity,
        src_ip=src_ip,
        method=request.method,
        path=request.url.path,
        status_code=200,
        user_agent=user_agent,
        details={
            "file_name": filename,
            "file_sha256": file_sha256,
            "bytes_served": bytes_served,
            "outcome": "allowed",
            "mode": settings.files_mode,
        },
    )
    return Response(content=content, status_code=200, media_type=media_type)
