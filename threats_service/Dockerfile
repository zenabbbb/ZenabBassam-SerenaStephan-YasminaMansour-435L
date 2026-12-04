# syntax=docker/dockerfile:1
# Threat Intelligence service image (Sprint II) - Serena Stephan
#
# Build from the repository root (the service imports common/ and serena_shared/):
#   docker build -f threats_service/Dockerfile -t serena-stephan/threats-service:2.0.0 .
# Files sent to the build are whitelisted in threats_service/Dockerfile.dockerignore.
#
# No secret is stored in the image: JWT_SECRET and SERVICE_KEY must be supplied
# at run time (docker run -e ... / Compose env), otherwise the container exits.

FROM python:3.13-slim

LABEL org.opencontainers.image.title="threats-service" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Serena Stephan" \
      org.opencontainers.image.description="Threat Intelligence micro-service (port 5005)"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=5005 \
    DB_PATH=/data/security.db \
    AUDIT_URL=http://audit:5003

WORKDIR /app

# Dependencies first so this layer is cached when only the code changes.
COPY threats_service/requirements.txt threats_service/requirements.txt
RUN pip install --no-cache-dir -r threats_service/requirements.txt gunicorn==23.0.0

COPY common/ common/
COPY serena_shared/ serena_shared/
COPY threats_service/ threats_service/

# Run as an unprivileged user; /data holds the persistent SQLite database.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /data && chown appuser:appuser /data
USER appuser
VOLUME ["/data"]

EXPOSE 5005
# --preload loads the app once in the master process, so a missing secret stops
# the container (exit code 78) instead of gunicorn restarting workers forever.
CMD ["sh", "-c", "exec gunicorn --preload --bind 0.0.0.0:${PORT} --workers 2 --access-logfile - --error-logfile - threats_service.serve:app"]
