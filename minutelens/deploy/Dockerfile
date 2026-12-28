# MinuteLens backend image. Build context: backend/ (see docker-compose.yml).
# Base image pinned by digest (python:3.13-slim-bookworm, digest looked up 2026-12-28; refresh deliberately).
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7 AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY requirements.lock .
# Every dependency is pinned and hash-checked (SR-20).
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --require-hashes --no-deps -r requirements.lock

FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
RUN groupadd --system --gid 10001 minutelens \
 && useradd --system --uid 10001 --gid minutelens --home-dir /nonexistent --shell /usr/sbin/nologin minutelens \
 && mkdir -p /data && chown 10001:10001 /data && chmod 0700 /data
COPY --from=build /opt/venv /opt/venv
COPY minutelens_api /app/minutelens_api
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MINUTELENS_DB_PATH=/data/minutelens.db \
    MINUTELENS_BIND=0.0.0.0 \
    MINUTELENS_IN_CONTAINER=1
USER 10001:10001
WORKDIR /app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).read() == b'ok' else 1)"]
ENTRYPOINT ["python", "-m", "minutelens_api"]
