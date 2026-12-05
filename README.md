# TrustVault (`TrustVault-AVSR`)

A server-enforced secure document-sharing vault built with **Python 3.12, FastAPI, Jinja2 (server-rendered, zero client JS), SQLAlchemy 2.0, Alembic, and PostgreSQL**.

Every document access decision passes through one deny-by-default function (`app/authz.py:authorize()`), revocation takes effect immediately on the next request, and every action and denied probe is recorded atomically in a hash-chained, trigger-protected `audit_log`.

---

## Architecture & Security Decisions

```text
app/
  main.py            # FastAPI app factory, security headers middleware, /healthz
  config.py          # Env-based configuration (refuses weak SECRET_KEY in production)
  db.py              # SQLAlchemy 2.0 engine & per-request session dependency
  models.py          # users, sessions (hashed id), documents (bytea), shares, audit_log
  auth/              # Argon2id passwords, 256-bit hashed sessions, CSRF HMAC, rate limit
  authz.py           # THE ONLY place document access decisions are made
  audit.py           # Append-only SHA-256 hash-chained log + chain verification
  files.py           # Filename sanitization, extension allowlist, magic-byte validation
  cli.py             # Admin account bootstrap (`python -m app.cli create-admin`)
  routes/            # pages.py, documents.py, shares.py, audit.py
  templates/         # Autoescaped Jinja2 server-rendered templates (no JS)
migrations/          # Alembic migrations + Postgres append-only audit_log trigger
tests/
  unit/              # Pure authz, crypto/CSRF, file validation, audit chain, route coverage
  integration/       # Live Postgres auth flows, 91-case authz matrix, G1-G5 gate tests
scripts/
  attack.py          # Red-team verification script against local or deployed URL
```

### Documented Design Decisions
- **Admin least privilege:** Admins (`is_admin=True`) can inspect the full audit log, revoke shares, and delete policy-violating documents, **cannot** read or download file bytes (`404`) unless explicitly granted a share, and can only be created via `python -m app.cli create-admin` (never via `/signup`).
- **Uploads & inline view allowlist:** Uploads are capped at 10 MB (`bytea` in Postgres) and restricted to `pdf`, `png`, `jpg`, `txt`, `csv`, `json`, `docx`, `xlsx`, and `zip` with magic-byte checks (blocking `.html`, `.svg`, `.js`, and executables). Only `pdf`, `png`, `jpg`, and `txt` render inline (`Content-Security-Policy: sandbox`); other allowed types show metadata only and require `download` permission.
- **No public links or signed URLs:** Sharing targets a registered user by email at level `view` or `download`. Every request resolves ownership and active share state live from Postgres (`SELECT ... FOR SHARE`) with `Cache-Control: no-store`.
- **Tamper-evident audit trail (`G5`):** Entries are written in the same DB transaction as the action, serialized with `pg_advisory_xact_lock`, hash-chained via `SHA256(prev_hash || canonical_json)`, and guarded by a Postgres `BEFORE UPDATE OR DELETE OR TRUNCATE` trigger plus revoked public mutation privileges.

---

## Local Setup (Under 10 Minutes)

### Prerequisites
- Python **3.12**
- A **PostgreSQL 16** database (local Postgres, Docker, or a free Neon/Supabase database + separate test database)

### 1. Create virtualenv and install dependencies
On Windows (PowerShell):
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```
On macOS / Linux:
```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

### 2. Configure environment variables
Copy `.env.example` to `.env` and fill in your Postgres URLs and a random `SECRET_KEY` (32+ chars):
```powershell
Copy-Item .env.example .env
```
Required `.env` keys:
- `APP_ENV=development` (`production` on Render/hosted deployment)
- `SECRET_KEY` — 32+ random characters
- `DATABASE_URL` — PostgreSQL URL for migrations & app
- `TEST_DATABASE_URL` — isolated PostgreSQL database URL for `pytest` (integration tests truncate all tables between tests)
- `APP_DATABASE_URL` *(optional)* — least-privilege runtime DB role with only `SELECT, INSERT` on `audit_log`

### 3. Run Alembic migrations
```powershell
.\.venv\Scripts\alembic.exe upgrade head
```

### 4. (Optional) Create an admin account
```powershell
.\.venv\Scripts\python.exe -m app.cli create-admin --email admin@example.com
```

### 5. Run the server
```powershell
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```
Visit `http://127.0.0.1:8000` (health endpoint at `/healthz`).

---

## Running Tests, Lint, and Red-Team Script

- **Lint & formatting:**
  ```powershell
  .\.venv\Scripts\ruff.exe check .
  .\.venv\Scripts\ruff.exe format --check .
  ```
- **Pure unit & route-coverage tests (no DB required):**
  ```powershell
  .\.venv\Scripts\python.exe -m pytest tests/unit -v
  ```
- **Full suite including PostgreSQL integration tests (requires `TEST_DATABASE_URL`):**
  ```powershell
  .\.venv\Scripts\python.exe -m pytest -v
  ```
- **Red-team verification against local or live deployment:**
  ```powershell
  .\.venv\Scripts\python.exe scripts/attack.py http://127.0.0.1:8000
  ```

---

## Deploying to Render

1. Push the repository to a **private** GitHub repo (make it public only right before the challenge deadline).
2. Create a PostgreSQL database (Neon, Supabase, or Render Postgres).
3. Deploy using `render.yaml` (`buildCommand: pip install -r requirements.txt`, `startCommand: alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT`, `healthCheckPath: /healthz`).
4. Set `DATABASE_URL`, `SECRET_KEY` (32+ random bytes), and `APP_ENV=production`.
5. Run `python scripts/attack.py https://<your-app>.onrender.com` and verify `/healthz` and `/audit/verify` in a fresh private browser window.

---

## Live Deployment & Red-Team Evidence

- **Live URL:** `https://trustvault-bdpx.onrender.com` (`/healthz` verified `200 {"status":"ok","db":"ok"}`)
- **Audit head hash at verification (`seq=14`):** `43e3f7cfcd757b65265885953c9aeb492daef556db0f29032302752b394dda5b`

```text
$ .\.venv\Scripts\python.exe scripts\attack.py https://trustvault-bdpx.onrender.com
[PASS] Health check + DB: HTTP 200 {"status":"ok","db":"ok"}
[PASS] Anonymous forced browsing: HTTP 401
[PASS] Tampered session cookie: HTTP 401
[PASS] IDOR & UUID guessing uniform 404: idor=404, guess=404
[PASS] Missing CSRF rejected: HTTP 403
[PASS] View-only blocks download & delete: view=200, download=403, delete=403
[PASS] Immediate revoke kills old link/id: revoke=303, post_view=404, post_dl=404
[PASS] Body document_id tampering rejected: HTTP 400
[PASS] Audit hash chain verified: HTTP 200 {"valid":true,"broken_seq":null,"head_hash":"43e3f7cfcd757b65265885953c9aeb492daef556db0f29032302752b394dda5b","total_entries":14,"reason":null}

Summary: 9/9 checks passed.
```

---

## Current Status & Honest Gaps

- Implemented and verified across **96 tests** (`pytest -v`: 77 unit/route-coverage tests + 19 integration suites covering the 91-case authorization matrix and G1–G5 gates against a Neon `test` branch) plus `ruff check .` and `ruff format --check .`.
- Deployed to Render (`https://trustvault-bdpx.onrender.com`) backed by Neon Lakebase Postgres (`production` branch) with `0001_initial_schema` migrated and `scripts/attack.py` passing **9/9 checks** against the live URL.
- **Pending / remaining before final lock (`Fri 11 Dec 2026, 9:00 AM IST`):**
  - Short demo GIF/video walkthrough and fresh-device incognito browser smoke test.
  - Adding an external keep-alive `GET` ping on `/healthz` so Render's free tier stays warm for judges.
  - Flipping the GitHub repository from Private to Public just before the deadline.
