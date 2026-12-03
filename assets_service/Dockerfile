# Asset Management service - Author: Zenab Bassam
# Build context is the repository root (shared code lives in common/).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY assets_service/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0

COPY common ./common
COPY assets_service ./assets_service

RUN useradd --create-home app && mkdir /data && chown app /data
USER app

# No secrets here: JWT_SECRET and SERVICE_KEY are supplied at run time.
ENV DB_PATH=/data/security.db APP_ENV=container
EXPOSE 5002

HEALTHCHECK --interval=10s --timeout=3s --retries=3   CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5002/health')"

# Long-lived worker threads, so each one can reuse its database connection.
CMD ["gunicorn", "--bind", "0.0.0.0:5002", "--workers", "1", "--threads", "4",      "--access-logfile", "-", "assets_service.sprint2.wsgi:app"]
