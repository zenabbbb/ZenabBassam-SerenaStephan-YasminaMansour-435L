# Assets service: Sprint II

Author: Zenab Bassam

Sprint I files are unchanged. `assets_service/sprint2/` wraps the Sprint I
application and adds environment configuration, consistent errors, health and
readiness endpoints, and three switchable optimizations.

## Commands (from `assets_service/`)

| Command | Purpose |
|---|---|
| `make install` | Install runtime and development dependencies |
| `make env` | Create `.env` with random secrets (never commit it) |
| `make build` / `make package` | Compile the sources / zip the runtime files |
| `make test` / `make coverage` | Pytest / Pytest with coverage report |
| `make profile` | All profiling, before and after |
| `make clean` | Remove caches and build output |
| `pyb` | PyBuilder: compile, test (85% coverage minimum), package |
| `docker compose up -d --build` | Assets (5002), Users (5001), Audit (5003) |
| `docker compose --profile demo up -d` | Also a broken instance on 5012 (500, 503) |

The Users service and Audit use the same ports as in `users_service/`, so stop
that stack before starting this one.

## Optimizations

1. Each worker thread reuses one database connection.
2. `GET /assets` lets SQLite build the JSON.
3. Audit events for forbidden requests are sent by a background thread.

Limitations: connection reuse only helps with long-lived worker threads (as in
the gunicorn container, not the Flask development server); queued audit events
are lost if the process stops or the queue is full.

## Postman

`Postman/Assets Service Sprint2 - Zenab Bassam.postman_collection.json`
(run the folders in order).
