# Users service, Sprint II (owner: Zenab Bassam)

Run these from `users_service/` with the virtual environment active.
All Sprint II code is new files; no Sprint I source file was edited.

| Command | What it does |
|---|---|
| `make install` | Install runtime and development dependencies |
| `make env` | Create `.env` with random secrets |
| `make build` | Compile the sources |
| `make test` / `make coverage` | Pytest suite / with coverage |
| `make package` | Build `dist/users_service-2.0.0.zip` |
| `make profile` | Timing, cProfile, line and memory reports in `reports/` |
| `pyb` | PyBuilder: compile, test (85% coverage minimum), package |
| `make docker-build`, `make docker-up` | Build and start Users and Audit |
| `docker compose --profile demo up -d` | Also start the 500/503 demo instance on port 5011 |
| `make docker-ps`, `docker-logs`, `docker-restart`, `docker-down` | Operate the containers |

Postman collection: `../Postman/Users Service Sprint2 - Zenab Bassam.postman_collection.json`.
Wait 60 seconds between full runs, because the last request fills the login limit.

## Replacing a credential
1. Generate a value: `python -c "import secrets; print(secrets.token_hex(32))"`
2. Replace `JWT_SECRET` or `SERVICE_KEY` in `.env`.
3. `docker compose up -d --force-recreate`
4. Tokens signed with the old JWT key now get 401; users log in again.

`make run` and `make run-audit` need `JWT_SECRET` and `SERVICE_KEY` set in the terminal; only Docker Compose reads `.env`.
