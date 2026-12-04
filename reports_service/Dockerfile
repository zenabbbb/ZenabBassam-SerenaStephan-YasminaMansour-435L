# syntax=docker/dockerfile:1
# Reports service image (Sprint II) - Serena Stephan
#
# Build from the repository root (the service imports common/ and serena_shared/):
#   docker build -f reports_service/Dockerfile -t serena-stephan/reports-service:2.0.0 .
# Files sent to the build are whitelisted in reports_service/Dockerfile.dockerignore.
#
# No secret is stored in the image: JWT_SECRET and SERVICE_KEY must be supplied
# at run time (docker run -e ... / Compose env), otherwise the container exits.

FROM python:3.13-slim

LABEL org.opencontainers.image.title="reports-service" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Serena Stephan" \
      org.opencontainers.image.description="Reports micro-service (port 5009)"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=5009 \
    DB_PATH=/data/security.db \
    AUDIT_URL=http://audit:5003

WORKDIR /app

# Dependencies first so this layer is cached when only the code changes.
COPY reports_service/requirements.txt reports_service/requirements.txt
RUN pip install --no-cache-dir -r reports_service/requirements.txt gunicorn==23.0.0

COPY common/ common/
COPY serena_shared/ serena_shared/
COPY reports_service/ reports_service/
# Reports reads tables that belong to other services. Their unchanged Sprint I
# database.py modules are included (nothing else of those services) so that
# deploy_serena/seed_reports_data.py can create a missing table with its
# owner's own init_db() instead of a copied schema.
COPY incidents_service/database.py incidents_service/database.py
COPY vulnerabilities_service/database.py vulnerabilities_service/database.py
COPY audit_service/database.py audit_service/database.py
COPY threats_service/database.py threats_service/database.py

# Run as an unprivileged user; /data holds the persistent SQLite database.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /data && chown appuser:appuser /data
USER appuser
VOLUME ["/data"]

EXPOSE 5009
# --preload loads the app once in the master process, so a missing secret stops
# the container (exit code 78) instead of gunicorn restarting workers forever.
CMD ["sh", "-c", "exec gunicorn --preload --bind 0.0.0.0:${PORT} --workers 2 --access-logfile - --error-logfile - reports_service.serve:app"]
