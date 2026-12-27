# Minimal hardened non-root container for AWS EC2 deployment
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Create unprivileged runtime user (UID/GID 1001)
RUN groupadd --gid 1001 appuser \
    && useradd --uid 1001 --gid 1001 --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /var/log/app \
    && chown 1001:1001 /var/log/app

# Copy only runtime backend code, package metadata, and synthetic decoy files
COPY pyproject.toml ./
COPY app ./app
COPY sandbox_files ./sandbox_files

RUN pip install --no-cache-dir . \
    && chown -R root:root /app \
    && chmod -R a-w /app

USER 1001:1001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-proxy-headers", "--no-server-header", "--no-access-log"]
