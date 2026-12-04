# Notification Management service: Sprint II

Author: Yasmina Mansour

Sprint I files are unchanged. `notifications_service/sprint2/` wraps the
Sprint I application.

## Commands (from `notifications_service/`)

| Command | Purpose |
|---|---|
| `make install` | Install runtime and development dependencies |
| `make env` | Create `.env` with random secrets (never commit it) |
| `make build` / `make package` | Compile the sources / zip the runtime files |
| `make test` / `make coverage` | Pytest / Pytest with coverage report |
| `make profile` | All profiling, before and after |
| `make clean` | Remove caches and build output |
| `pyb` | PyBuilder: compile, test (85% coverage minimum), package |
| `docker compose up -d --build` | Notifications (5008), Users (5001), Audit (5003) |
| `docker compose --profile demo up -d` | Also a broken instance on 5018 |

Stop other stacks that use ports 5001 and 5003 first.

## Optimizations

1. Indexed lookup of notifications by user and by severity and status.
2. A user's list and the search let SQLite build the JSON.
3. Audit events are sent by a background thread.

## Limitations

Queued audit events are lost if the process stops. The Users and Audit
containers run the Sprint I code and are only dependencies.

## Postman

`Postman/Notifications Service Sprint2 - Yasmina Mansour.postman_collection.json`.
Run the folders in order.
