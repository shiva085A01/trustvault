# TrustVault-AVSR

TrustVault lets an owner share a private file with a colleague, choose whether they can download it, and withdraw access to the same link. The owner can see who opened the file, when they downloaded it, and what happened after access was revoked.

[Open TrustVault](https://trustvault-bdpx.onrender.com) · [Deployment health](https://trustvault-bdpx.onrender.com/healthz) · [Threat model and tests](THREATS.md) · [AI engineering log](PROMPTS.md)

![Browser walkthrough showing a private upload, a view grant, an attachment download, revocation and the owner's audit trail](docs/trustvault-demo.gif)

[Local homepage design](docs/home-1440.png) · [Mobile homepage](docs/home-390.png). These previews and the walkthrough show the approved navy-and-cyan interface. Deployment status is tracked separately by GitHub Actions and Render.

## Try it with two accounts

1. Sign up in two separate browser profiles. Use one account as the owner and one as the reviewer.
2. Upload a small text file as the owner. It appears under **Owned by Me** as private. Open **Manage access**, enter the reviewer's registered email, and choose **View only**.
3. Refresh **My Documents** as the reviewer. Open the file under **Shared with Me** and keep that tab open.
4. Open **Manage access** again, enter the same recipient, choose **View and download**, and click **Share**. Refresh the reviewer's tab and use **Download Attachment**.
5. Use **Revoke** beside the recipient. Refresh the saved document URL as the reviewer. The server returns 404. Open **Document audit** from the owner's **Manage access** panel to see the download, revoke and denied view in UTC. Select **Denied** to isolate the failed access.

## Run locally

Start with Git, Python 3.12 and PostgreSQL 16. The following commands use Docker to provide PostgreSQL on an unused local port 5432. Run them from PowerShell in a fresh checkout.

```powershell
git clone https://github.com/shiva085A01/trustvault.git
cd trustvault
docker run --name trustvault-pg -d -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=trustvault -v trustvault-pgdata:/var/lib/postgresql/data postgres:16
docker exec trustvault-pg sh -c 'until pg_isready -q -h 127.0.0.1 -U postgres; do sleep 1; done; createdb -U postgres trustvault_test'
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open [the local app](http://127.0.0.1:8000). On macOS or Linux, use the same Git and Docker commands, then run:

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
cp .env.example .env
python -m alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

For an existing PostgreSQL installation, create databases named `trustvault` and `trustvault_test` and put their URLs in `.env`. The loopback example uses local development credentials. The optional admin CLI prompts for the password: `python -m app.cli create-admin --email admin@example.com` inside the virtual environment.

## Verify the checkout

From the project root on Windows:

```powershell
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\ruff.exe format --check .
.\.venv\Scripts\python.exe -m pytest -q
```

In an activated Unix virtual environment, run `ruff check .`, `ruff format --check .` and `python -m pytest -q`. The unit suite also runs independently with `python -m pytest tests/unit -q`. The integration suite uses a direct `TEST_DATABASE_URL`, creates a unique schema, runs the actual migrations, and removes that schema afterward. Its database login needs schema creation and role creation privileges for the audit privilege test. CI supplies an isolated PostgreSQL 16 service.

| Guarantee | Implementation | Evidence |
| --- | --- | --- |
| Private by default and server-enforced permissions | Every document endpoint calls the policy in `app/authz.py`. The decision uses the session user, owner, document state and active grant. | [HTTP authorization matrix](tests/integration/test_authz_matrix.py), [route inventory](tests/unit/test_route_coverage.py) |
| Revocation applies on the next request | Reads take shared locks and management actions take an exclusive document lock. Saved URLs recheck access. Content has `Cache-Control: no-store`. | [Revocation and concurrency tests](tests/integration/test_gates_g1_to_g5.py) |
| One record per document action | Each successful read or mutation writes its audit record before committing. An embedded image or PDF has a metadata request and a separately authorized byte request. Only the byte request records a content view. Matched security actions returning a client error record a denied attempt. | [Direct previews and rejected requests](tests/integration/test_audit_requests.py) |
| Append-only, verifiable history | PostgreSQL serializes audit writers using an advisory lock. Each row hashes the preceding hash and the canonical event fields. A trigger rejects updates, deletes and truncation. Owners see their own documents' history, including deleted documents, and their account events. Admins can inspect the full log. | [Audit implementation](app/audit.py), [schema migration](migrations/versions/0001_initial_schema.py), [tamper and scoping tests](tests/integration/test_gates_g1_to_g5.py) |

FastAPI serves autoescaped Jinja2 pages. SQLAlchemy stores the file bytes and related records in PostgreSQL. The default upload limit is 10 MiB. Passwords use Argon2id. The browser holds an opaque session cookie and the database stores its hash. Admins can manage grants, delete documents and inspect the audit trail. Reading file contents requires ownership or an active grant.

## Deploy on Render

Deploy the Blueprint in [render.yaml](render.yaml) and provide a PostgreSQL database. The build installs the Python requirements. The start command runs Alembic before starting Uvicorn. A successful `/healthz` response includes both app and database status.

| Setting | Purpose |
| --- | --- |
| `APP_ENV=production` | Enables secure cookies and production secret validation. |
| `SECRET_KEY` | A private random value of at least 32 characters for CSRF signing. The Blueprint generates one. |
| `DATABASE_URL` | Database connection for the deployment. |
| `DATABASE_URL_UNPOOLED` | Direct owner connection for migrations when using a pooler. |
| `APP_DATABASE_URL` | Dedicated non-owner web login. Provision it after the first migration and apply the grants below. |
| `TEST_DATABASE_URL` | Direct connection to a separate test database for development and CI. |

To use a restricted runtime role, create a non-owner database login without inherited administrative privileges. After running migrations, apply [runtime-grants.sql](scripts/runtime-grants.sql) as the migration owner using `psql -v runtime_role=trustvault_app -f scripts/runtime-grants.sql` against the same database. Set `APP_DATABASE_URL` to the new login. Its audit privileges are SELECT and INSERT. If this variable is omitted, the server falls back to `DATABASE_URL`. This checkout does not establish which role the hosted service is using.

The [submission health workflow](.github/workflows/deployment-health.yml) requests the public health endpoint every ten minutes during the submission window on 11 December 2026, from 07:38 to 10:28 IST, once it is on GitHub's default branch with Actions enabled. It also supports a manual run. GitHub may delay scheduled jobs. A cold start can still take time.

## Verification record

On 7 December 2026, 107 tests passed against PostgreSQL 16 on Windows, and Ruff passed its lint and format checks. A separate non-owner database login exercised upload, sharing, download, revocation and chain verification with the documented runtime grants.

Two independent Chrome sessions exercised signup, login, upload, both permission levels, download, revocation and the owner audit. The downloaded bytes matched the original. A fresh Chrome profile also reached the existing Render login and signup pages, and its public health check returned `{"status":"ok","db":"ok"}`.

On 8 December 2026, the redesigned interface passed 108 tests on a disposable local PostgreSQL 16 database. The GIF shows the new interface using two local Chrome sessions. Browser checks covered widths from 320 to 1320 pixels, keyboard navigation, reduced motion, the two-account sharing flow, and the outcome filter. The recipient's download matched the upload and the saved URL returned 404 on the first request after revocation. The sample image decoded and Chrome rendered the sample PDF inside the reader.

A later responsiveness pass on 8 December 2026 made the account header stay compact with long emails, enlarged document controls to at least 44 CSS pixels, moved the phone login form before the photograph, and stacked the workspace and reader at widths up to 900 pixels. The login button is fully visible at 320 × 568. Chromium 156 checked 98 rendered page states across 14 viewport sizes from 320 to 1440 pixels, including both sides of the 690- and 900-pixel breakpoints, with no page-wide horizontal overflow or action-target failures. Keyboard disclosures, focus, the skip link and reduced motion also passed. These checks used synthetic long-content fixtures and simulated viewports.

The same local pass ran all 108 existing tests against disposable PostgreSQL 17.12, with Ruff lint and formatting checks passing. A separate two-account browser flow exercised signup, upload, view-only access, permission upgrade, an exact-byte download, immediate revocation, scoped audit filters, hash-chain verification, confirmed deletion, retained history in the owner audit, logout and login. Hosted verification and a physical second-device check are still pending.

The following output was recorded for the earlier hosted revision in commit `0fa4d34`. The recorded head identifies the prefix ending at entry 14. New activity changes the current head.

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

## Known limits

- A reviewer can retain content already displayed or downloaded. Revocation controls subsequent server requests. PDF, PNG, JPEG and plain text can be previewed. Other allowed formats show metadata and require download permission to inspect their contents.
- Login and signup rate limits are per server process. A multi-worker deployment needs a shared counter. Configure Uvicorn to trust only the deployment's actual reverse proxies when resolving client IPs.
- The audit page displays the most recent 250 matching events. The verifier checks the entire chain. An administrator with control of the database can replace or truncate history and recompute hashes. Independent saved checkpoints help detect changes to an earlier prefix.
- The 8 December redesign and responsive refinements have been verified locally. Their hosted checks and the challenge's physical second-device check are pending; simulated Chromium viewports do not cover Safari or Firefox.
