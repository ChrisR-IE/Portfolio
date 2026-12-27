# Local Developer & Agent Architecture Reference (`audit.md`)

> **LOCAL ONLY** — Excluded from Git (`.gitignore`) and Docker builds (`.dockerignore`). Never deploy this file to AWS EC2.

## 1. Module Boundaries & Design Invariants

| Module | Owns | Must NEVER Do |
| --- | --- | --- |
| `app/main.py` | Thin app factory `create_app()`, middleware attachment, conditional router mounting, `/healthz` (quiet), `GET /`. | Contain business/security detection rules or direct file I/O. |
| `app/config.py` | `Settings` (`pydantic-settings`), env validation, feature toggles, mode switches (`FILES_MODE`, `AUTH_MODE`). | Hold mutable runtime state or hardcode secrets. |
| `app/logger.py` | `EventLogger`, `LogSink` protocol, `StdoutSink`, `RotatingFileSink`, recursive control-char sanitization, strict JSONL schema. | Depend on FastAPI `Request` objects or router modules. |
| `app/security.py` | Pure ASGI `SecurityMiddleware`, `resolve_client_ip` (`TRUSTED_PROXIES`), `detect_raw_path_attack`, `SlidingWindowTracker`, `LockoutTracker`, security headers, streaming body limit, rate limiter. | Serve application routes or inspect plaintext credentials. |
| `app/routers/files.py` | `/files` listing toggle + `/files/{filename:path}` sandboxed file access (`canary`/`strict`), symlink & traversal defense, SHA-256 + `bytes_served` logging. | Serve files outside `sandbox_files/`, follow symlinks, or serve HTML content types. |
| `app/routers/auth.py` | `POST /login` pure monitoring (no demo accounts), manual malformed JSON handling, brute-force detection (`lockout`/`honeypot`). | Log plaintext passwords, raw login bodies, or return 500 on malformed JSON. |
| `app/routers/probes.py` | Recon/breach signature classifier + catch-all 404 scanning burst monitor. | Be mounted before explicit routers (must always mount **last**). |

### Core Security Invariants
1. **No plaintext secrets in logs**: `auth.py` only logs sanitized `username` and `password_present: bool`.
2. **No spoofed `src_ip`**: `X-Forwarded-For` is completely ignored unless `TRUSTED_PROXIES` is explicitly configured and matches the socket peer IP.
3. **No path/symlink escape**: Both `SecurityMiddleware` (raw undecoded `raw_path`) and `files.py` (`_validate_filename`, `is_symlink()`, `resolve().is_relative_to()`, `O_NOFOLLOW`) enforce strict sandboxing.
4. **Bounded memory**: All in-memory trackers (`SlidingWindowTracker`, `LockoutTracker`) enforce `max_keys` eviction and sliding-window expiration.
5. **Surface hardening**: `/docs`, `/redoc`, `/openapi.json` are disabled by default (`ENABLE_DOCS=false`); container runs as non-root UID `1001` with `read_only: true`, `cap_drop: [ALL]`, `--no-server-header`.

---

## 2. How to Extend Safely in Future Sessions

### Adding a New Feature Router
1. Create `app/routers/<feature>.py` with `router = APIRouter(...)` that reads `request.app.state.settings`, `request.app.state.event_logger`, and `get_client_ip(request)`.
2. Add an `enable_<feature>_router: bool = Field(default=True)` toggle in `app/config.py` and document it in `.env.example`.
3. Mount it in `app/main.py` **before** `probes.router` (so the catch-all never shadows it).
4. Add an isolated `tests/test_<feature>_router.py` suite covering both happy/security paths and the router toggle.

### Adding a New SIEM Log Sink (e.g., Splunk HEC, CloudWatch API, Syslog)
1. Implement a class satisfying `LogSink` (`emit(self, payload: str) -> None` and `close(self) -> None`) in `app/logger.py` or a new `app/sinks/<name>.py`.
2. Add optional env settings in `app/config.py` and register the sink in `build_event_logger()` (or via `event_logger.register_sink(...)`).
3. No router code needs any changes—every event automatically routes to the new sink.

### Adding New Synthetic Decoy Files
1. Place 100% synthetic placeholder files in `sandbox_files/` (never real credentials or PII).
2. If the file should emit `high` severity in `canary` mode or require `X-API-Key` in `strict` mode, append its filename to `FILES_SENSITIVE_NAMES`.

---

## 3. Audit & Change History

### 2026-12-26 — Initial Architecture & Implementation
- Created modular FastAPI backend (`app/main.py`, `app/config.py`, `app/logger.py`, `app/security.py`, `app/routers/{files,auth,probes}.py`).
- Added 100% synthetic canary/sample files in `sandbox_files/`.
- Configured env-driven modes: `FILES_MODE=canary|strict`, `FILES_LISTING_ENABLED=true|false`, `FILES_API_KEY`, `AUTH_MODE=lockout|honeypot`, `TRUSTED_PROXIES`, `ENABLE_DOCS=false`, and per-router feature toggles.
- Excluded demo authentication credentials per project requirements (`/login` strictly monitors and rejects all login attempts).
- Hardened `Dockerfile` (UID 1001, `--no-server-header`, `--no-access-log`, read-only `/app`) and `docker-compose.yml` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `tmpfs /tmp`).
- Verified with `pytest` on Python 3.12.10 (`.venv\Scripts\python.exe -m pytest -v`): **27 passed, 0 failed, 1 non-blocking Starlette `httpx2` deprecation warning in 0.38s** (2026-12-27).

### 2026-12-27 — Pre-Deployment Audit Fixes & Ready-to-Deploy Status
- **Status:** **READY TO DEPLOY** (first deployable version for on-demand AWS EC2 sessions).
- **Applied Fixes (from adversarial read-only audit):**
  1. Removed `readme = "README.md"` from `pyproject.toml` so `docker build` succeeds cleanly without copying `README.md` into the runtime image.
  2. Added `--workers 1` and `--no-proxy-headers` to `uvicorn` `CMD` in `Dockerfile` (prevents multi-worker in-memory state/log-rotation fragmentation and prevents Uvicorn from bypassing `TRUSTED_PROXIES`).
  3. Restricted `/healthz` rate-limit bypass in `app/security.py` to `GET` and `HEAD` only, and added `HEAD` support to `/healthz` in `app/main.py`.
  4. Added `SlidingWindowTracker.check_and_record()` in `app/security.py` so rejected rate-limit floods (`429`) do not grow per-IP deques unboundedly or self-extend lockout windows.
- **Final Verification:** `.venv\Scripts\python.exe -m pytest -v` on Python 3.12.10 — **27 passed, 0 failed, 2 non-blocking warnings in 0.31s** (Starlette `httpx2` deprecation warning + OpenAPI duplicate operation ID warning on `GET`/`HEAD /healthz` when `ENABLE_DOCS=true`).

---

## 4. Deferred / Future Enhancements

Items intentionally deferred from v1 to keep the initial EC2 release small, readable, and modular—revisit when adding a reverse proxy, enabling docs, or expanding endpoints:

- **Reverse Proxy `X-Forwarded-For` Hardening (#3):** Collect *all* `X-Forwarded-For` headers (RFC 9110 multi-header format) instead of only the first, and fail closed to `peer_ip` (`break`) on malformed hops during right-to-left `TRUSTED_PROXIES` resolution. (Important before putting Nginx/ALB/Cloudflare in front of EC2.)
- **Strict Filename Allowlist for Windows NTFS (#6):** Enforce a strict filename regex in `app/routers/files.py` (blocking trailing dots, spaces, and `::$DATA`) and match `resolved.name.lower()` against `sensitive_file_set` if ever running `FILES_MODE=strict` natively on Windows rather than Linux containers.
- **Wrong-Method Semantics & OpenAPI Schema Hygiene (#7):** Set `include_in_schema=False` on `probes.py` (and separate `GET`/`HEAD` on `/healthz` if OpenAPI warnings matter) and consider shifting 404 probe logging to a FastAPI `404` exception handler so wrong-method requests on explicit routes (`GET /login`, `POST /files/...`) return `405` instead of `404`.
- **Additional Negative Regression Tests (#8):** Add dedicated unit tests for `FILES_MODE=strict` with `FILES_API_KEY=""` (fail-closed) and `ENABLE_DOCS=true` combined with `ENABLE_PROBES_ROUTER=true`.
- **Duplicate & Negative `Content-Length` Logging (#9):** Inspect all `Content-Length` headers (rejecting mismatched duplicates with `400`) and emit `invalid_content_length` SIEM events on negative values.
- **Relaxed CSP for Interactive Docs (#10):** Relax `Content-Security-Policy` strictly on `/docs` and `/redoc` if `ENABLE_DOCS=true` is used in browsers.
- **Unhandled `500` SIEM Logging (#11):** Catch unhandled exceptions in `SecurityMiddleware` (or global exception handler) to emit a sanitized `internal_server_error` JSONL event.
- **Compose Env Override & Ignore Hygiene (#12):** Use `${LOG_TO_STDOUT:-true}` and `${LOG_FILE_PATH:-/var/log/app/security.jsonl}` in `docker-compose.yml` so `.env` overrides compose defaults, and add `*.egg-info/`, `build/`, `dist/` to `.dockerignore`.
- **Minor Tracker & Import Hygiene (#13):** Simplify `_evict_if_needed`, prune expired lockouts before evicting in `LockoutTracker`, and optionally switch Uvicorn to `--factory app.main:create_app` to avoid import-time initialization.
