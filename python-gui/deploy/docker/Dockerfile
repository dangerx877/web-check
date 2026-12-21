# syntax=docker/dockerfile:1.7
# WebCheck Pro 3 – headless server image (REST API, background workers, scheduler, CLI).
# No Qt/GUI libraries: the desktop GUI is installed with pip / the Windows installer / PyInstaller.
#
# Build (from python-gui/):   docker build -f deploy/docker/Dockerfile -t webcheck-pro:3.0.0 .
# Run:                        see deploy/docker/docker-compose.yml and docs/INSTALL.md
ARG PYTHON_IMAGE=python:3.12-slim

# --------------------------------------------------------------------------- builder --
FROM ${PYTHON_IMAGE} AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /src
RUN python -m venv /opt/webcheck-pro \
 && /opt/webcheck-pro/bin/pip install --upgrade pip setuptools wheel
# Dependencies first (layer cache): everything except PySide6.
COPY requirements-server.txt ./
RUN /opt/webcheck-pro/bin/pip install -r requirements-server.txt
# Then the application itself (no deps: PySide6 is deliberately not installed in the server image).
COPY pyproject.toml README.md ./
COPY webcheck_pro ./webcheck_pro
RUN /opt/webcheck-pro/bin/pip install --no-deps . \
 && /opt/webcheck-pro/bin/python -m compileall -q /opt/webcheck-pro/lib

# --------------------------------------------------------------------------- runtime --
FROM ${PYTHON_IMAGE} AS runtime
ARG VERSION=3.0.0
LABEL org.opencontainers.image.title="WebCheck Pro" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.description="WebCheck Pro server: REST API, workers, scheduler" \
      org.opencontainers.image.licenses="MIT"

# Non-root runtime user with a fixed UID/GID (match it when bind-mounting host directories).
RUN groupadd --system --gid 10001 webcheck \
 && useradd --system --uid 10001 --gid webcheck --home-dir /data --no-create-home \
            --shell /usr/sbin/nologin webcheck \
 && mkdir -p /data /app \
 && chown webcheck:webcheck /data \
 && chmod 0700 /data

COPY --from=builder /opt/webcheck-pro /opt/webcheck-pro
COPY deploy/docker/entrypoint.py deploy/docker/healthcheck.py /app/

# Read-only root FS friendly: no bytecode writes, all state below WCP_HOME (/data volume),
# temporary files in /tmp (mount a tmpfs there when the root FS is read-only).
ENV PATH="/opt/webcheck-pro/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    HOME=/data \
    TMPDIR=/tmp \
    WCP_HOME=/data \
    WCP_API_HOST=0.0.0.0 \
    WCP_API_PORT=8765 \
    WCP__GENERAL__LOCAL_MODE=false

VOLUME ["/data"]
WORKDIR /data
USER webcheck:webcheck
EXPOSE 8765

# Only meaningful for the `api` role; the healthcheck reports healthy for worker/scheduler/one-shots
# (compose additionally disables it for those services).
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD ["python", "/app/healthcheck.py"]

ENTRYPOINT ["python", "/app/entrypoint.py"]
CMD ["api"]
