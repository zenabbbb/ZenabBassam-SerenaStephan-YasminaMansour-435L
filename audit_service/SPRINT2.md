# Audit service: Sprint II

Author: Zenab Bassam

Sprint I files are unchanged. `audit_service/sprint2/` wraps the Sprint I
application and adds environment configuration, consistent errors, health and
readiness endpoints, and three switchable optimizations.

## Commands (from `audit_service/`)

| Command | Purpose |
|---|---|
| `make install` | Install runtime and development dependencies |
| `make env` | Create `.env` with random secrets (never commit it) |
| `make build` / `make package` | Compile the sources / zip the runtime files |
| `make test` / `make coverage` | Pytest / Pytest with coverage report |
| `make profile` | All profiling, before and after |
| `make clean` | Remove caches and build output |
| `pyb` | PyBuilder: compile, test (85% coverage minimum), package |
| `docker compose up -d --build` | Audit (5003) and Users (5001) |
| `docker compose --profile demo up -d` | Also a broken instance on 5013 (500, 503) |

Stop the `users_service` and `assets_service` stacks first: same ports.

## Optimizations

1. Each worker thread reuses one database connection.
2. `GET /logs` lets SQLite build the JSON.
3. The service writes its own 403 events directly instead of over HTTP.

Limitation: connection reuse only helps with long-lived worker threads (as in
the gunicorn container, not the Flask development server).

## Postman

`Postman/Audit Service Sprint2 - Zenab Bassam.postman_collection.json`
(run the folders in order).
