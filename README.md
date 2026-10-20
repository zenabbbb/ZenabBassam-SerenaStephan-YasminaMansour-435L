# Security Incident Detection and Response Management System

**EECE 435L - Software Tools Lab | Sprint I**

**Team:** Zenab Bassam, Serena Stephan, Yasmina Mansour

## Project overview

This project implements the backend of a Security Incident Detection and Response Management System. It provides REST APIs for registering users, recording organizational assets, reporting incidents, tracking known threats and vulnerabilities, managing notifications and response playbooks, generating security reports, and reviewing audit records.

The goal is to keep the information used during a security investigation in one system while limiting sensitive operations to authorized users. The application is organized into nine Flask services, each with its own routes and database logic. No frontend is included; the APIs are exercised using Postman.

## Services and responsibilities

| Service | Owner | Port | Main responsibilities |
|---|---|---:|---|
| Users and Identity Management | Zenab Bassam | 5001 | User registration, login, profile management and account access |
| Asset Management | Zenab Bassam | 5002 | Create, list, search, update and delete organizational assets |
| Security Audit Logging | Zenab Bassam | 5003 | Store and query security activity records |
| Incident Management | Yasmina Mansour | 5004 | Record incidents, assign analysts, manage incident status and investigation notes |
| Threat Intelligence | Serena Stephan | 5005 | Store, validate, retrieve, search, update and delete threat indicators |
| Security Playbooks and Response | Serena Stephan | 5006 | Maintain incident response playbooks, ordered actions and action status |
| Vulnerability Management | Yasmina Mansour | 5007 | Track vulnerabilities, their affected assets and remediation status |
| Notifications and Alerts | Yasmina Mansour | 5008 | Create, find and manage user notifications |
| Security Reports | Serena Stephan | 5009 | Produce summary, incident, asset, threat, vulnerability and activity reports |

## Architecture and data flow

The application uses Python, Flask, SQLite, JSON-based REST endpoints and JWT authentication. Services share the `security.db` database, whose connection helper is in `common/db.py`. Although the services expose separate HTTP APIs, **they do not each have an independent database**. Shared database tables and foreign keys support relationships between users, assets, incidents, vulnerabilities, playbooks and response actions.

```mermaid
flowchart TD
    P["Postman API Client"]

    subgraph Services["Flask Backend Services"]
        U["Users :5001"]
        AS["Assets :5002"]
        AU["Audit :5003"]
        IN["Incidents :5004"]
        TH["Threats :5005"]
        PL["Playbooks :5006"]
        VU["Vulnerabilities :5007"]
        NO["Notifications :5008"]
        RE["Reports :5009"]
    end

    P -->|"Register / Login"| U
    U -->|"Issues JWT"| P

    P -->|"Authenticated API Requests"| AS
    P --> IN
    P --> TH
    P --> PL
    P --> VU
    P --> NO
    P --> RE
    P --> AU

    AUTH["common/auth.py - Shared JWT and RBAC Module"]
    AUTH -.->|"Used internally by protected services"| AS
    AUTH -.-> IN
    AUTH -.-> TH
    AUTH -.-> PL
    AUTH -.-> VU
    AUTH -.-> NO
    AUTH -.-> RE
    AUTH -.-> AU

    DB[("Shared SQLite Database - security.db")]

    U --> DB
    AS --> DB
    AU --> DB
    IN --> DB
    TH --> DB
    PL --> DB
    VU --> DB
    NO --> DB
    RE -->|"Reads statistics"| DB

    U -->|"Security events"| AU
    AS --> AU
    IN --> AU
    TH --> AU
    PL --> AU
    VU --> AU
    NO --> AU
```

A typical request starts when a user logs in through `POST /users/login` and receives a JWT. Protected endpoints expect the token in `Authorization: Bearer <token>`. The `roles_required()` decorator in `common/auth.py` verifies the token and checks the role before a route runs. The service then validates the request, performs its database operation and returns a JSON response. Services call the Audit service's internal logging endpoint to record relevant activities. The Reports service obtains its counts and summaries by querying shared tables, rather than storing independent report snapshots.

**Code organization:** Each service's `app.py` declares its HTTP routes, `models.py` contains its data operations and validation logic, and `database.py` contains its table initialization (where applicable). `common/db.py` centralizes the SQLite connection, and `common/auth.py` centralizes JWT and role-based access checks.

## Installation and local setup

### Requirements

- Python 3 and `pip` installed on the machine
- A terminal (Windows Command Prompt, or Terminal on macOS and Linux)
- Postman for API requests
- The repository's `requirements.txt` for Python dependencies

Clone the repository and enter its root directory:

```cmd
git clone https://github.com/zenabbbb/ZenabBassam-SerenaStephan-YasminaMansour-435L.git
cd ZenabBassam-SerenaStephan-YasminaMansour-435L
```

Create and activate a virtual environment on Windows:

```cmd
py -3 -m venv venv
venv\Scripts\activate
```

On **macOS or Linux**:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```cmd
python -m pip install -r requirements.txt
```

On macOS or Linux, use `python3 -m pip install -r requirements.txt` if `python` is not found outside the virtual environment. 

### Database initialization

`security.db` is created automatically at the repository root the first time a service starts, and each service creates the tables it needs. Start the Users service first, since you need it to register and log in. Start the Reports service last, after the other services have run at least once: it only reads existing tables and returns `503` if they are missing.

**Creating the first administrator.** In an empty database, the first registered account may choose its own role. Send this request to `POST http://localhost:5001/users/register`:

```json
{
  "full_name": "Admin User",
  "username": "admin",
  "email": "admin@example.com",
  "password": "Admin1234",
  "department": "Security",
  "role": "Security Administrator"
}
```

After that, only an authenticated Security Administrator can register accounts with another role. Everyone else who self-registers becomes a Regular User. Passwords need at least 8 characters, including a letter and a digit.

### Start the services

Run the commands **from the repository root**, with the virtual environment active. Keep each server running in its own terminal window.

The Users service should start first and Reports last.

```cmd
python -m users_service.app
python -m assets_service.app
python -m audit_service.app
python -m incidents_service.app
python -m threats_service.app
python -m playbooks_service.app
python -m vulnerabilities_service.app
python -m notifications_service.app
python -m reports_service.app
```

## API reference

The examples below summarize implemented routes. Full request cases, including success and error scenarios, are included in the `Postman/` directory.

| Service | Method | Endpoint | Purpose |
|---|---|---|---|
| Users | POST | `/users/register` | Register user |
| Users | POST | `/users/login` | Obtain JWT |
| Users | GET | `/users` | List users |
| Users | GET | `/users/{username}` | Get user |
| Users | PUT | `/users/{id}` | Update user |
| Users | DELETE | `/users/{id}` | Delete user |
| Assets | POST, GET | `/assets` | Create or list assets |
| Assets | GET | `/assets/search` | Search assets |
| Assets | GET, PUT, DELETE | `/assets/{id}` | Read, update or delete asset |
| Audit | POST, GET | `/logs` | Create or list logs |
| Audit | GET | `/logs/search` | Search logs |
| Audit | GET | `/logs/user/{user_id}` | List logs for user |
| Audit | GET, DELETE | `/logs/{id}` | Read or delete log |
| Incidents | POST, GET | `/incidents` | Create or list incidents |
| Incidents | GET | `/incidents/{id}` | Read incident |
| Incidents | PUT | `/incidents/{id}/assign` | Assign analyst |
| Incidents | PUT | `/incidents/{id}/status` | Update incident status |
| Incidents | POST | `/incidents/{id}/notes` | Add investigation note |
| Threats | POST, GET | `/threats` | Add or list indicators |
| Threats | GET | `/threats/search` | Search indicators |
| Threats | GET, PUT, DELETE | `/threats/{id}` | Read, update or delete indicator |
| Playbooks | POST, GET | `/playbooks` | Create or list playbooks |
| Playbooks | GET, DELETE | `/playbooks/{id}` | Read or delete playbook |
| Playbooks | POST | `/playbooks/{id}/actions` | Add an ordered action |
| Playbooks | PUT | `/actions/{id}/status` | Change action status |
| Vulnerabilities | POST, GET | `/vulnerabilities` | Add or list vulnerabilities |
| Vulnerabilities | GET | `/vulnerabilities/search` | Search vulnerabilities |
| Vulnerabilities | GET, PUT, DELETE | `/vulnerabilities/{id}` | Read, update or delete vulnerability |
| Notifications | POST | `/notifications` | Create notification |
| Notifications | GET | `/notifications/user/{user_id}` | Get a user's notifications |
| Notifications | GET, PUT, DELETE | `/notifications/{id}` and `/notifications/{id}/read` | Read, mark read or delete notification |
| Notifications | GET | `/notifications/search` | Search notifications |
| Reports | GET | `/reports/summary` | Overall system counts |
| Reports | GET | `/reports/incidents` | Incident statistics |
| Reports | GET | `/reports/assets` | Asset statistics |
| Reports | GET | `/reports/threats` | Threat counts by severity/type and recent threats |
| Reports | GET | `/reports/vulnerabilities` | Vulnerability statistics |
| Reports | GET | `/reports/activity` | Login and audit activity statistics |

The Audit service also exposes `POST /logs/internal` for service-to-service audit events using the configured internal service key. This is not a regular user-facing endpoint.

### Example request and response

All examples assume the Users service is running on port 5001. First, log in to get a token:

```
POST http://localhost:5001/users/login
Content-Type: application/json

{ "username": "admin", "password": "Admin1234" }
```

```json
{ "status": "success", "message": "Login successful", "token": "<JWT>", "role": "Security Administrator" }
```

Then use the token to add a threat indicator through the Threat Intelligence service:

```
POST http://localhost:5005/threats
Authorization: Bearer <JWT>
Content-Type: application/json

{
  "threat_type": "IP Address",
  "threat_value": "203.0.113.45",
  "description": "Known brute-force source",
  "severity": "High",
  "source": "Internal SOC feed"
}
```

```json
{ "status": "success", "message": "Threat indicator added", "threat": { "id": 1, "threat_type": "IP Address", "threat_value": "203.0.113.45", "severity": "High" } }
```

Common error responses for the same request:

| Case | Status |
|---|---|
| No `Authorization` header | `401` |
| Logged in as a Regular User | `403` |
| Missing field or invalid severity | `400` |
| Same indicator added twice | `409` |


## Authentication, roles and validation

JWTs are issued during successful login and expire after two hours. Every protected route declares the permitted roles through `@roles_required(...)` in `common/auth.py`. Supported roles are Security Administrator, Security Analyst, Auditor and Regular User. Administrators handle management actions; analysts can investigate and perform selected response operations; auditors have read-only access to supported resources and can generate reports; regular users have narrower account, incident and notification access. Exact permissions are defined per route in the source code.

The services return JSON responses with meaningful HTTP status codes:

| Code | Meaning |
|---|---|
| `200 OK` | Existing data retrieved or an update/deletion completed |
| `201 Created` | A new record was created |
| `400 Bad Request` | Missing required fields, invalid formats or unsupported values |
| `401 Unauthorized` | Missing, invalid or expired token, or failed login |
| `403 Forbidden` | Authenticated role lacks permission |
| `404 Not Found` | Requested record does not exist |
| `409 Conflict` | Duplicate unique indicator, playbook name or response-action step |
| `503 Service Unavailable` | The Reports service cannot query a required database table |

Validation is service-specific. For example, the Threat Intelligence service checks the format of IP addresses, domains and hashes; playbooks reject invalid severity values and duplicate action step numbers. Database queries use parameterized values to avoid inserting user inputs directly into SQL expressions. Sensitive operations check authorization before database modifications.

### Test evidence

Some screenshots of the Postman runs are stored in the [`docs/screenshots/`](docs/screenshots/) folder.

| Screenshot | What it shows |
|---|---|
| `login-success.png` | `POST /users/login` returning `200` and a JWT |
| `threat-created.png` | `POST /threats` returning `201` |
| `threat-forbidden.png` | A Regular User receiving `403` on `POST /threats` |
| `threat-duplicate.png` | Adding the same indicator twice returning `409` |
| `report-summary.png` | `GET /reports/summary` returning system counts |

![Threat created](docs/screenshots/threat-created.png)
![Forbidden for a Regular User](docs/screenshots/threat-forbidden.png)

## Database organization

The main tables are `users`, `assets`, `incidents`, `investigation_notes`, `threats`, `logs`, `vulnerabilities`, `notifications`, `playbooks` and `response_actions`. Each service's `database.py` defines the tables it manages, while `common/db.py` centralizes the shared SQLite connection and base tables.

Key relationships include an asset's optional owner (`assets.owner_id` to `users.id`), incidents and investigation notes, vulnerabilities and affected assets, and response actions connected to a parent playbook and optionally to an assigned user. The shared database connection enables foreign-key checks to maintain valid relationships between records and uses SQLite's WAL mode to allow database reads and writes to happen concurrently more efficiently. Playbook response actions use a foreign key with cascading deletion of child actions when the parent playbook is deleted.

The Reports service reads across these tables through helper functions in `reports_service/models.py`. 


## Postman collections and testing

All nine services have Postman collections in the [`Postman/`](Postman/) directory. The filenames identify their owners:

- **Zenab Bassam:** Users, Assets and Audit
- **Yasmina Mansour:** Incidents, Vulnerabilities and Notifications
- **Serena Stephan:** Threat Intelligence, Playbooks and Reports

To test the project:

1. Start the required Flask servers using the commands above. 
2. In Postman, choose **Import** and select the relevant `.postman_collection.json` file from `Postman/`.
3. Open the collection's **Variables** tab and check that the URLs match the port table above. Each collection uses these variables:
   - `usersUrl`: the Users service, `http://localhost:5001`. The Users collection is the exception and uses `baseUrl` for the same address.
   - `<service>Url`: the service under test, for example `assetsUrl`, `auditUrl`, `incidentsUrl`, `threatUrl`, `playbookUrl`, `vulnUrl`, `notifUrl` and `reportsUrl`.
   - `token`: the administrator's JWT.
   - `analystToken`, `auditorToken` and `userToken`: the JWTs for the other three roles.

   The token variables start empty. They are filled automatically only after you register and log in as each role, so run the setup requests at the top of each collection before the endpoint requests.
4. Run the setup requests in order to register accounts where needed and log in. Some login requests save the JWT into collection variables for later requests. 
5. Send the endpoint requests, comparing the actual HTTP status codes and JSON bodies against the documented expected behavior. Where requests modify data, retrieve the resource afterward or inspect `security.db` to confirm the change.

## Team collaboration and GitHub evidence

The repository is shared by three team members, with each member responsible for three services as shown in the service table. Each service was developed on its own `feature/...` branch (for example `feature/playbooks-service` and `feature/reports-service`) and merged into `main` through a pull request. Each member committed under their own GitHub account, and the full history is visible in the repository's commit log and pull request list.

## References and acknowledgments

- [Flask documentation](https://flask.palletsprojects.com/)
- [Python `sqlite3` documentation](https://docs.python.org/3/library/sqlite3.html)
- [Postman Learning Center](https://learning.postman.com/docs/)
- [PyJWT documentation](https://pyjwt.readthedocs.io/)

**External code and credits:** The project uses these third-party Python packages: Flask (web framework), PyJWT (token creation and verification), `requests` (service-to-service calls to the Audit service) and the standard-library `sqlite3` and `hashlib` modules. No code was copied from other repositories.

**AI assistance disclosure:** AI assisted with documenting the Postman collections. We also used it to support us with syntax and debugging.


## Notes for reviewers

This is a course development project, not a production deployment. It uses localhost development servers and a shared SQLite file. The authentication secrets are hardcoded as placeholders in `common/auth.py`:

- `SECRET_KEY` signs and verifies the JWTs.
- `SERVICE_KEY` authorizes service-to-service calls to the Audit service's `POST /logs/internal` endpoint.

A real deployment would load both values from environment variables or a secrets manager instead of keeping them in source code.
