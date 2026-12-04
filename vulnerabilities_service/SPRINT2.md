# Vulnerability Management service: Sprint II

Author: Yasmina Mansour

Sprint I files are unchanged. `vulnerabilities_service/sprint2/` wraps the
Sprint I application.

## Commands (from `vulnerabilities_service/`)

| Command | Purpose |
|---|---|
| `make install` | Install runtime and development dependencies |
| `make env` | Create `.env` with random secrets (never commit it) |
| `make build` / `make package` | Compile the sources / zip the runtime files |
| `make test` / `make coverage` | Pytest / Pytest with coverage report |
| `make profile` | All profiling, before and after |
| `make clean` | Remove caches and build output |
| `pyb` | PyBuilder: compile, test (85% coverage minimum), package |
| `docker compose up -d --build` | Vulnerabilities (5007), Users (5001), Audit (5003) |
| `docker compose --profile demo up -d` | Also a broken instance on 5017 |

Stop other stacks that use ports 5001 and 5003 first.

## Optimizations

1. Indexed lookup of assets (by name or id) and of vulnerabilities (by
   severity and status).
2. List and search let SQLite build the JSON.
3. Audit events are sent by a background thread.

## Limitations

Queued audit events are lost if the process stops. The Users and Audit
containers run the Sprint I code and are only dependencies.

## Postman

`Postman/Vulnerabilities Service Sprint2 - Yasmina Mansour.postman_collection.json`.
Run the folders in order.
