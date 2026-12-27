# Portfolio Cloud Server

A lightweight, modular, defense-in-depth Python 3.12+ (FastAPI) monitoring backend built for on-demand **AWS EC2** deployments and SIEM log ingestion (**AWS CloudWatch**, **Splunk**, **Wazuh**).

## Features
- **Sandboxed File Monitoring (`/files`, `/files/{filename}`)**: Serves 100% synthetic sample/decoy files from `sandbox_files/`, strictly blocks path traversal (`../`, `%2e%2e%2f`), backslashes, null bytes, and symlink escapes, and logs every access with filename, SHA-256 hash, bytes served, and outcome (`allowed` / `denied`). Configurable via `FILES_MODE=canary|strict` and `FILES_LISTING_ENABLED=true|false`.
- **Monitored Login Endpoint (`POST /login`)**: Rejects all unauthorized logins without ever logging plaintext passwords, safely handles malformed/non-object payloads, and detects brute-force bursts (`AUTH_MODE=lockout|honeypot`).
- **Recon & Scanner Detection**: Flags high-signal probes (`/.env`, `/admin`, `/wp-login.php`, `/backup.sql`, unusual HTTP methods) and 404 scanning bursts.
- **Defense-in-Depth Middleware**: Security response headers, trusted-proxy-aware `src_ip` resolution, request body-size limit (both `Content-Length` and streamed), bounded per-IP rate limiting, and control-character sanitization against log injection.
- **Pluggable SIEM JSONL Logging**: Emits one valid JSON object per line to `stdout` and an optional rotating log file.

## Quick Start (AWS EC2 / Docker)

```bash
cp .env.example .env
docker compose up -d --build
```

Verify health:
```bash
curl -i http://127.0.0.1:8000/healthz
```

View live SIEM JSONL events:
```bash
docker compose logs -f monitoring-api
```

Stop when ending your on-demand EC2 monitoring session:
```bash
docker compose down
```

## Local Development & Tests

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```

## SIEM Ingestion Notes
- **AWS CloudWatch**: Configure Docker's `awslogs` driver or point the CloudWatch Agent at `/var/log/app/security.jsonl` (bind-mount `./logs:/var/log/app` in `docker-compose.yml` with UID `1001` ownership).
- **Splunk**: Point a Splunk Universal Forwarder monitor stanza at `security.jsonl` with `sourcetype=_json`.
- **Wazuh**: Add a `<localfile>` block with `<log_format>json</log_format>` pointing to `security.jsonl`.
