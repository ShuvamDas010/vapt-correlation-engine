# VAPT + Incident Correlation Engine

A Rust-based defensive security platform that **joins vulnerability data with security logs**. It scans authorized lab machines with Nmap, turns open ports into findings, ingests security logs, and uses a rule-based correlation engine to raise **incidents with a documented risk score and supporting evidence**.

> Built as a final-semester cyber security project. It runs only in a controlled lab, against machines you are authorized to test.

## The idea

A vulnerability scanner tells you **what is weak**. Logs tell you **what is happening**. Alone, each is noisy. Together they answer the real question: *"Is a weak machine being attacked right now?"*

```
 Nmap scan ──► ports & services ──► findings (potential)  ──┐
                                                            ├─► correlation engine ──► incidents
 Linux auth log / JSON / app log ──► normalized events   ──┘        (rules, risk score, evidence)
                                                                          │
                              REST API (login, roles) ◄──────────────────┘
```

## What is implemented

| Area | What works |
|---|---|
| **Foundation** | Rust (stable), Axum, Tokio, SQLx + PostgreSQL migrations, typed errors, structured logging |
| **Authentication** | Register/login, Argon2id password hashing, signed JWT (HS256, 8 h), roles `admin` and `analyst` |
| **Assets** | CRUD for lab machines (IP validated, criticality low/medium/high/critical) |
| **Scanner** | Nmap runs in the background (connect scan, service detection, top 100 ports) with a timeout; XML output is parsed and stored |
| **Findings** | 8 exposure rules turn open ports into findings. Findings are always marked `potential`, with no invented CVE or CVSS |
| **Risk score** | Per-asset score from open findings and asset criticality (documented formula) |
| **Log collection** | Parsers for Linux auth logs (`sshd`, `sudo`), JSON events and application logs, into one common event model |
| **Correlation** | 3 configurable rules produce incidents with explanation, risk score (0-100), severity and evidence |
| **Incidents** | List, detail with evidence, status workflow (`open`, `investigating`, `resolved`, `false_positive`) |
| **Tests** | 300+ automated unit, database and API tests |

## What is NOT implemented (honest list)

- OpenVAS and OWASP ZAP integration (only Nmap is integrated)
- Real CVE and CVSS import (findings are rule-based and labelled `potential`)
- Windows Security log parsing
- Web dashboard (React) and HTML/PDF reports
- Login rate limiting, password change, token revocation
- Scheduled scans

## Tech stack

Rust (stable), Axum, Tokio, SQLx, PostgreSQL, Serde, Argon2, jsonwebtoken, roxmltree, tracing. External tool: Nmap.

## Requirements

- Windows 11 (developed and tested here)
- [Rust](https://rustup.rs) (stable) with the MSVC build tools
- PostgreSQL
- [Nmap](https://nmap.org/download.html)
- A lab target you are authorized to scan (for example a Kali VM in VirtualBox)

## Setup

1. Create the database (use `127.0.0.1`, not `localhost`, in the connection URL):

   ```sql
   CREATE DATABASE vapt;
   ```

2. Create `backend/.env` (this file is git-ignored, never commit it):

   ```
   APP_NAME=vapt-correlation-engine
   APP_HOST=127.0.0.1
   APP_PORT=8080
   DATABASE_URL=postgres://postgres:YOUR_PASSWORD@127.0.0.1:5432/vapt
   RUST_LOG=info
   JWT_SECRET=<a random string of at least 32 characters>
   NMAP_PATH='C:\Program Files (x86)\Nmap\nmap.exe'
   SCAN_TIMEOUT_SECS=300
   ```

   A special character in the password must be URL-encoded (for example `@` becomes `%40`). Generate a secret with:

   ```powershell
   $b = New-Object byte[] 48; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
   ```

3. Run the server (migrations and default rules are applied automatically):

   ```powershell
   cd backend
   cargo run
   ```

   Expected: `database migrations are up to date` and `server listening on http://127.0.0.1:8080`.

4. Create the first user. The **first** registered user becomes `admin`; after that only an admin can create users:

   ```powershell
   $cred = Get-Credential -UserName admin -Message "choose a password (12+ characters)"
   $creds = @{ username = $cred.UserName; password = $cred.GetNetworkCredential().Password } | ConvertTo-Json
   Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/api/v1/auth/register -ContentType "application/json" -Body $creds
   ```

## Demo (about 5 minutes)

```powershell
# 1. Log in
$login = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/api/v1/auth/login -ContentType "application/json" -Body $creds
$headers = @{ Authorization = "Bearer $($login.token)" }

# 2. Register the lab machine as an asset (registering it declares you are authorized to scan it)
$body = @{ name = "Kali VM"; ip_address = "192.168.0.238"; criticality = "low" } | ConvertTo-Json
$asset = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/api/v1/assets -Headers $headers -ContentType "application/json" -Body $body

# 3. Scan it (runs in the background) and read the result
$scan = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/api/v1/scans -Headers $headers -ContentType "application/json" -Body (@{ asset_id = $asset.id } | ConvertTo-Json)
Start-Sleep -Seconds 60
Invoke-RestMethod "http://127.0.0.1:8080/api/v1/scans/$($scan.id)" -Headers $headers

# 4. Send a security log (a sample SSH brute-force is in sample-data/)
$text = Get-Content ..\sample-data\linux-auth-bruteforce.log -Raw
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/events/ingest?format=linux-auth&asset_id=$($asset.id)&utc_offset=%2B05%3A30" -Headers $headers -ContentType "text/plain" -Body $text

# 5. Run the correlation engine and read the incidents
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/api/v1/correlation/run -Headers $headers
$inc = Invoke-RestMethod http://127.0.0.1:8080/api/v1/incidents -Headers $headers
$inc | Format-Table severity, risk_score, status, rule_key, title
(Invoke-RestMethod "http://127.0.0.1:8080/api/v1/incidents/$($inc[0].id)" -Headers $headers).explanation
```

With the sample log and an asset that has an open finding, the result is two `high` incidents with risk score 75: **Possible account compromise** (6 failed logins, then a successful login from the same address) and **Suspicious activity against a vulnerable asset**.

## API overview

All endpoints except `/health`, `/api/v1/info`, `/auth/register` (first user only) and `/auth/login` need `Authorization: Bearer <token>`.

| Area | Endpoints |
|---|---|
| Auth | `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `GET /api/v1/auth/me` |
| Assets | `GET/POST /api/v1/assets`, `GET/PUT/DELETE /api/v1/assets/{id}` |
| Scans | `POST /api/v1/scans`, `GET /api/v1/scans`, `GET /api/v1/scans/{id}`, `POST /api/v1/scans/{id}/analyze` |
| Findings | `GET /api/v1/findings`, `GET/PATCH /api/v1/findings/{id}` |
| Risk | `GET /api/v1/risk`, `GET /api/v1/risk/{asset_id}` |
| Events | `POST /api/v1/events/ingest?format=linux-auth\|json\|app-log`, `GET /api/v1/events` |
| Correlation | `POST /api/v1/correlation/run` |
| Incidents | `GET /api/v1/incidents`, `GET/PATCH /api/v1/incidents/{id}` |
| Rules | `GET /api/v1/rules`, `PATCH /api/v1/rules/{id}` (admin only) |
| Summary | `GET /api/v1/summary` |

## Database

Migrations in `backend/migrations/` create these tables: `assets`, `users`, `scans`, `scan_ports`, `findings`, `events`, `correlation_rules`, `incidents`, `incident_evidence` (plus SQLx's `_sqlx_migrations`).

## Correlation rules

| Rule | Detects | Default |
|---|---|---|
| `ssh-bruteforce-then-success` | A successful login preceded by failed logins from the same address | 5 failures within 10 min, severity high |
| `ssh-bruteforce-attempt` | A burst of failed logins with no success after it | 5 failures within 10 min, severity medium |
| `attack-on-vulnerable-asset` | Failed logins, unknown users or web requests against an asset that has open findings | 3 events within 60 min, severity high |

**Incident risk score (0-100):** base points by rule severity (info 10, low 25, medium 45, high 65, critical 85), plus 10 each for: source address outside private ranges, activity at 3x the threshold, a privileged account (root/admin), the logged-in account having failed just before, an open high or critical finding; plus 5 or 10 for a high or critical asset. A score of 90 or more raises the severity to critical. Every incident stores a plain-language explanation of its own score.

## Security design

- Scan targets must be **registered assets**, a **single IP address**, and **private or loopback** only. The target is parsed as an IP (never passed as text), Nmap is started without a shell, with fixed safe options and a timeout.
- Passwords are hashed with Argon2id. Login errors are identical for a wrong username and a wrong password, and a dummy hash is computed for unknown users to avoid timing leaks.
- JWTs are signed with a secret from the environment and verified with a pinned algorithm.
- All SQL uses bound parameters.
- Log text is treated as untrusted: control characters are removed, lengths are capped, IPs are validated, uploads are limited to 2 MB.
- Findings produced by our own rules cannot carry a CVE or CVSS and cannot be marked `confirmed`.

## Tests

```powershell
cd backend
cargo test -- --test-threads=1
```

Database tests use isolated temporary databases (`sqlx::test`), so they do not touch your real data. One test that runs real Nmap is ignored by default; run it with `cargo test --lib real_nmap -- --ignored` after setting `NMAP_PATH`.

## Project layout

```
backend/
  migrations/        SQL migrations (0001 to 0006)
  src/               config, error, auth, models, database, scanner, analysis,
                     collector, correlation and the API modules
  tests/             API and database integration tests
sample-data/         sample Nmap XML, SSH brute-force log, JSON events, app log
```

## Legal and ethical note

Only scan machines you own or are explicitly authorized to test. This tool performs discovery and service detection only: no exploitation, no brute forcing, no persistence.