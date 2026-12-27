"""Thin FastAPI entry point: wires config, security middleware, and enabled routers."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request

from app.config import Settings
from app.logger import EventLogger, LogSink, build_event_logger
from app.routers import auth, files, probes
from app.security import (
    LockoutTracker,
    SecurityMiddleware,
    SlidingWindowTracker,
    get_client_ip,
)


def create_app(
    settings: Settings | None = None,
    *,
    extra_sinks: list[LogSink] | None = None,
) -> FastAPI:
    """Application factory enabling clean testing of router toggles and modes."""
    cfg = settings or Settings()
    event_logger: EventLogger = build_event_logger(cfg, extra_sinks=extra_sinks)

    rate_limiter = SlidingWindowTracker(
        window_seconds=cfg.rate_limit_window_seconds,
        max_keys=cfg.rate_limit_max_tracked_ips,
    )
    auth_failure_tracker = SlidingWindowTracker(
        window_seconds=cfg.auth_brute_force_window_seconds,
        max_keys=cfg.rate_limit_max_tracked_ips,
    )
    auth_lockout_tracker = LockoutTracker(max_keys=cfg.rate_limit_max_tracked_ips)
    scan_404_tracker = SlidingWindowTracker(
        window_seconds=cfg.scan_404_window_seconds,
        max_keys=cfg.rate_limit_max_tracked_ips,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            event_logger.close()

    application = FastAPI(
        title=cfg.app_name,
        docs_url="/docs" if cfg.enable_docs else None,
        redoc_url="/redoc" if cfg.enable_docs else None,
        openapi_url="/openapi.json" if cfg.enable_docs else None,
        lifespan=lifespan,
    )

    application.state.settings = cfg
    application.state.event_logger = event_logger
    application.state.rate_limiter = rate_limiter
    application.state.auth_failure_tracker = auth_failure_tracker
    application.state.auth_lockout_tracker = auth_lockout_tracker
    application.state.scan_404_tracker = scan_404_tracker

    application.add_middleware(
        SecurityMiddleware,
        settings=cfg,
        event_logger=event_logger,
        rate_limiter=rate_limiter,
    )

    @application.api_route("/healthz", methods=["GET", "HEAD"])
    async def healthz() -> dict[str, str]:
        """Minimal quiet health check (excluded from SIEM logs unless erroring)."""
        return {"status": "ok"}

    @application.get("/")
    async def root(request: Request) -> dict[str, str]:
        """Minimal service landing endpoint logged at info severity."""
        event_logger.emit_event(
            event_type="root_access",
            severity="info",
            src_ip=get_client_ip(request),
            method=request.method,
            path=request.url.path,
            status_code=200,
            user_agent=request.headers.get("user-agent"),
            details={"outcome": "allowed"},
        )
        return {"service": cfg.app_name, "status": "ok"}

    if cfg.enable_files_router:
        application.include_router(files.router)
    if cfg.enable_auth_router:
        application.include_router(auth.router)
    # Mount probes catch-all last so it never shadows explicit feature routes
    if cfg.enable_probes_router:
        application.include_router(probes.router)

    return application


app = create_app()
