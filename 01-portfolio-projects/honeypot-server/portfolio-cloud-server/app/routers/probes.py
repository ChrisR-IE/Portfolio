"""Recon/breach probe signature detection and 404 scanning burst monitor (mount last)."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.config import Settings
from app.logger import EventLogger
from app.security import SlidingWindowTracker, get_client_ip

router = APIRouter(tags=["probes"])

# High-signal reconnaissance and breach probe patterns mapped to SIEM categories
_RECON_PREFIX_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("/.env", "env_secret_probe"),
    ("/.git", "git_repo_probe"),
    ("/.aws", "cloud_credential_probe"),
    ("/.ssh", "ssh_key_probe"),
    ("/wp-login.php", "wordpress_probe"),
    ("/wp-admin", "wordpress_probe"),
    ("/wp-config.php", "wordpress_probe"),
    ("/xmlrpc.php", "wordpress_probe"),
    ("/admin", "admin_panel_probe"),
    ("/administrator", "admin_panel_probe"),
    ("/phpmyadmin", "db_admin_probe"),
    ("/pma", "db_admin_probe"),
    ("/actuator", "spring_actuator_probe"),
    ("/cgi-bin", "cgi_exploit_probe"),
    ("/server-status", "server_status_probe"),
    ("/console", "debug_console_probe"),
    ("/debug", "debug_console_probe"),
    ("/config.json", "config_exposure_probe"),
    ("/docker-compose", "infra_config_probe"),
)

_BACKUP_SUFFIXES: tuple[str, ...] = (
    ".sql",
    ".bak",
    ".old",
    ".swp",
    ".tar.gz",
    ".zip",
    ".dump",
)


def classify_probe(path: str) -> str | None:
    """Return a probe category if `path` matches a known recon/breach signature."""
    normalized = path.lower().rstrip("/") or "/"
    for prefix, category in _RECON_PREFIX_CATEGORIES:
        if normalized == prefix or normalized.startswith(f"{prefix}/") or normalized.startswith(f"{prefix}."):
            return category
    if any(normalized.endswith(suffix) for suffix in _BACKUP_SUFFIXES):
        return "backup_dump_probe"
    return None


@router.api_route(
    "/{full_path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
)
async def catch_all_probe(full_path: str, request: Request) -> JSONResponse:
    """Log recon probes, general unknown paths, and 404 scanning bursts."""
    del full_path  # Use normalized request.url.path for consistent telemetry
    settings: Settings = request.app.state.settings
    event_logger: EventLogger = request.app.state.event_logger
    scan_tracker: SlidingWindowTracker = request.app.state.scan_404_tracker

    src_ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent")
    path = request.url.path

    not_found_count, _ = scan_tracker.record(src_ip)
    probe_category = classify_probe(path)
    burst_triggered = not_found_count >= settings.scan_404_threshold

    if probe_category is not None:
        event_logger.emit_event(
            event_type="recon_probe",
            severity="high",
            src_ip=src_ip,
            method=request.method,
            path=path,
            status_code=404,
            user_agent=user_agent,
            details={
                "probe_category": probe_category,
                "not_found_count": not_found_count,
                "outcome": "denied",
            },
        )
        if burst_triggered:
            event_logger.emit_event(
                event_type="scanner_burst_detected",
                severity="high",
                src_ip=src_ip,
                method=request.method,
                path=path,
                status_code=404,
                user_agent=user_agent,
                details={
                    "not_found_count": not_found_count,
                    "threshold": settings.scan_404_threshold,
                    "window_seconds": settings.scan_404_window_seconds,
                    "outcome": "denied",
                },
            )
    elif burst_triggered:
        event_logger.emit_event(
            event_type="scanner_burst_detected",
            severity="high",
            src_ip=src_ip,
            method=request.method,
            path=path,
            status_code=404,
            user_agent=user_agent,
            details={
                "not_found_count": not_found_count,
                "threshold": settings.scan_404_threshold,
                "window_seconds": settings.scan_404_window_seconds,
                "outcome": "denied",
            },
        )
    else:
        event_logger.emit_event(
            event_type="not_found_probe",
            severity="low",
            src_ip=src_ip,
            method=request.method,
            path=path,
            status_code=404,
            user_agent=user_agent,
            details={
                "not_found_count": not_found_count,
                "outcome": "denied",
            },
        )

    return JSONResponse(status_code=404, content={"detail": "Not found"})
