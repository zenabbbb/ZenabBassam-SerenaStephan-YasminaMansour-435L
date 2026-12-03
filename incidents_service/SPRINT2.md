# Incident Management service: Sprint II

Author: Yasmina Mansour

Sprint I files are unchanged. `incidents_service/sprint2/` wraps the Sprint I
application.

## Commands (from `incidents_service/`)

| Command | Purpose |
|---|---|
| `make install` | Install runtime and development dependencies |
| `make env` | Create `.env` with random secrets (never commit it) |
| `make build` / `make package` | Compile the sources / zip the runtime files |
| `make test` / `make coverage` | Pytest / Pytest with coverage report |
| `make profile` | All profiling, before and after |
| `make clean` | Remove caches and build output |
| `pyb` | PyBuilder: compile, test (85% coverage minimum), package |
| `docker compose up -d --build` | Incidents (5004), Users (5001), Audit (5003) |
| `docker compose --profile demo up -d` | Also a broken instance on 5014 |

Stop other stacks that use ports 5001 and 5003 first.

## Professional enhancements

1. Circuit breaker around the call to the Users service (`sprint2/circuit.py`,
   `GET /incidents/circuit`).
2. Health and readiness checks (`GET /health`, `GET /ready`).
3. Security data analytics (`GET /incidents/analytics?since=YYYY-MM-DD`).

## Optimizations

1. Indexed lookup of assets (by name or id) and of notes (by incident).
2. `GET /incidents` lets SQLite build the JSON.
3. Audit events are sent by a background thread.

## Limitations

The circuit state is kept in memory by one process. Queued audit events are
lost if the process stops. The Users and Audit containers run the Sprint I
code and are only dependencies.

## Postman

`Postman/Incidents Service Sprint2 - Yasmina Mansour.postman_collection.json`.
Run folders 1 to 6 in order. Before folder 7 run `docker compose stop users`;
before folder 8 run `docker compose start users` and wait 10 seconds.
