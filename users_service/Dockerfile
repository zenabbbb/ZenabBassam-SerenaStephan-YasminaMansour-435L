# Users and Identity Management service - Author: Zenab Bassam
# Build context is the repository root (shared code lives in common/).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY users_service/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0

COPY common ./common
COPY audit_service ./audit_service
COPY users_service ./users_service

RUN useradd --create-home app && mkdir /data && chown app /data
USER app

# No secrets here: JWT_SECRET and SERVICE_KEY are supplied at run time.
ENV DB_PATH=/data/security.db APP_ENV=container
EXPOSE 5001

HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5001/health')"

# One worker: the rate limiter keeps its counters in memory.
CMD ["gunicorn", "--bind", "0.0.0.0:5001", "--workers", "1", "--threads", "4", \
     "--access-logfile", "-", "users_service.sprint2.wsgi:app"]
