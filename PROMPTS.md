# Prompt & Engineering Log (`PROMPTS.md`)

> Honest record of design catches, bugs found while building **TrustVault-AVSR**, and how I verified and fixed them.

## 1. Python 3.12 Environment & Credential Hygiene
- **Issue:** Running bare `python` on this Windows machine resolved to Python 3.15.2 (too new for some prebuilt wheels and outside the target Python 3.12 stack), while `snovasys_inst.pdf` (containing portal login credentials) and `snovasys_submission_details.pdf` sat in the repo root.
- **Fix:** Added both PDFs and `.env` to `.gitignore` before running `git init`, and created `.venv` explicitly from Python 3.12.8 (`C:\Users\venka\anaconda3\python.exe`).

## 2. `audit_log` Foreign Key & Timestamp Hashing Pitfall
- **Initial AI assumption / risk:** Adding a foreign key from `audit_log.document_id` to `documents.id` and letting Postgres populate `audit_log.ts` via `server_default=now()`.
- **Why that fails:**
  1. An FK on `document_id` prevents recording `denied` audit rows when an attacker guesses a non-existent document UUID (IDOR probe), and forces cascade/restriction friction on document lifecycle.
  2. Letting Postgres pick `ts` *after* Python hashes the payload makes `entry_hash` unverifiable unless the row is updated afterwards — which the append-only trigger forbids.
- **Fix:** Removed cascading FKs from `audit_log` (`document_id`, `actor_id`, `target_user_id` stored as indexed UUID snapshots) and generated `ts = datetime.now(UTC)` in Python before computing `SHA256(prev_hash || canonical_json(...))`, normalized with `.astimezone(UTC).isoformat()` on verify.

## 3. Sandboxed Inline View vs `X-Frame-Options: DENY`
- **Issue:** Applying global `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'` to every response breaks embedding `/documents/{id}/inline` inside an `<iframe>` on `/documents/{id}` in a real browser.
- **Fix:** Keep `X-Frame-Options: DENY` and `frame-ancestors 'none'` on every HTML/API route, while `/documents/{id}/inline` specifically sets `Content-Security-Policy: sandbox; frame-ancestors 'self'` and `X-Frame-Options: SAMEORIGIN` plus `Cache-Control: no-store`.

## 4. Double-Rendered Template `Content-Length` & Starlette `Jinja2Templates` API
- **Bugs caught during review & tests:**
  1. An early draft of `app/web.py` rendered `TemplateResponse` twice and copied `headers=dict(response.headers)` across renders, which would have kept the first render's shorter `Content-Length` header on the second response.
  2. `tests/unit/test_route_coverage.py` crashed on import with `TypeError: Jinja2Templates.__init__() got an unexpected keyword argument 'autoescape'` in Starlette `1.10.0`.
- **Fix:** Resolved the anonymous CSRF scope before rendering `TemplateResponse` once, and constructed an explicit `jinja2.Environment(..., autoescape=select_autoescape(["html", "xml"], default=True))` passed to `Jinja2Templates(env=...)`.

## 5. Dependency Ordering (`401` vs `403` on Anonymous Protected POSTs)
- **Bug caught while designing authz matrix:** Placing `Depends(verify_csrf)` before `require_user` on protected POST routes caused unauthenticated requests without cookies to receive `403` (CSRF) instead of `401` (unauthenticated).
- **Fix:** Added `require_authenticated_csrf` which orders `require_user` before `verify_csrf`, returning `401` for anonymous callers and `403` for authenticated CSRF tampering.

## 6. Append-Only Trigger Blocking Integration Test Cleanup
- **Issue:** Defining `audit_log_immutable_trg` on `BEFORE UPDATE OR DELETE OR TRUNCATE` (`FOR EACH STATEMENT`) also blocks `TRUNCATE TABLE audit_log` in `pytest` teardown between integration tests.
- **Fix:** Test fixture isolation in `tests/integration/conftest.py` explicitly disables `audit_log_immutable_trg` only inside the test teardown `TRUNCATE` block and restores it in `finally:`.

## 7. Missing `qualname` in `alembic.ini` & Neon Pooled vs Direct URLs
- **Bug caught running `alembic upgrade head` against live Neon:** `logging.config.fileConfig` failed with `KeyError: 'qualname'` because `[logger_sqlalchemy]` and `[logger_alembic]` in `alembic.ini` lacked `qualname` fields. Also, initial `app/config.py` only loaded `.env` (missing Neon's `.env.local`) and pointed Alembic at the pooled `DATABASE_URL` instead of `DATABASE_URL_UNPOOLED`.
- **Fix:** Added `qualname = sqlalchemy.engine` and `qualname = alembic` to `alembic.ini`, updated `app/config.py` to load `.env.local` before `.env`, and wired `migrations/env.py` to prefer `DATABASE_URL_UNPOOLED` while keeping pooled `DATABASE_URL` with `pool_recycle=300` for runtime requests.

## 8. Postgres 16+/Neon `SET LOCAL ROLE` Membership in Least-Privilege Audit Test
- **Bug caught running `pytest` against Neon:** `test_g5_db_trigger_and_restricted_role_block_update_delete_truncate` failed with `permission denied to set role "tv_ro_test_role"` because on Postgres 16+/Neon non-superuser roles cannot `SET LOCAL ROLE` to a newly created role without explicit membership, and a bare `try...finally` was also masking that error if unhandled.
- **Fix:** Explicitly granted `tv_ro_test_role` membership to `current_user` (`EXECUTE format('GRANT tv_ro_test_role TO %I', current_user)`) and removed the masking `try...finally` so any real privilege setup error fails loudly, while asserting that both the restricted role AND the table owner trigger block `UPDATE`/`DELETE`/`TRUNCATE` on `audit_log`.
## 9. Final review with OpenAI Codex, 7 December 2026

The request was to finish TrustVault against the three PDFs and prepare a GitHub push for approval. Codex reviewed the existing implementation and made the changes below. These entries describe work observed in this session.

- **A green route test inspected only the health endpoint.** A check that required the download and share routes to appear failed. FastAPI 0.165.1 wraps included routers. The test now walks their effective route contexts and verifies each document route's authorization dependency.
- **A direct inline read left no view event.** A database-backed regression requested a document preview directly. The only row was the upload. Serving inline bytes now commits a view record. For images and PDFs the surrounding page records a metadata open, so loading the image or PDF produces one content-view event. Early authentication, CSRF and form-validation rejections also get one denied record.
- **The audit screen labeled local time as UTC.** The browser recording used a database configured for Asia/Kolkata. A timestamp with a +05:30 offset displayed as if it were UTC. A template filter now converts the timestamp before formatting. The unit test checks that 10:30 at +05:30 displays as 05:00 UTC.
- **A configuration test depended on the developer's environment.** The full suite initially failed when the test runner supplied a separate web database login. The fallback test now clears that optional variable before asserting the default. Each PostgreSQL test run also creates its own schema.

The final local run passed 107 tests on PostgreSQL 16. The browser demo used separate owner and reviewer sessions and synthetic data. The earlier hosted evidence remains dated separately in the README.

## 10. Interface redesign with OpenAI Codex, 8 December 2026

The request was to redesign every page with formal visual effects and preserve the hiring challenge's working flows. Codex rebuilt the Jinja templates and CSS and used OpenAI image generation for the vault photograph. Motion uses CSS and respects the device's reduced-motion preference. The stylesheet and photograph have two fixed public routes. Uploads continue to use the protected document routes.

The first mobile layout put the upload form above the library, leaving existing files below the first screen. After inspecting the narrow layout, Codex put the library first and added an upload shortcut. A database regression checks that administrators see grant controls while an ordinary view recipient sees only the reader link. Audit filter tests check both the requested outcome and the owner's existing document scope.

## 11. Responsive interface review with ChatGPT, 8 December 2026

The request was to continue the responsive review of the existing interface, fix alignment and touch interactions across device sizes, and keep the changes local for review. Work resumed from GitHub commit `73e372e749d4d54cdabaefc357d22c3e202f41ea` after the earlier task was recovered from a screenshot.

- **Long account names expanded the phone header.** The identity now uses single-line truncation, retains its full accessible text and email tooltip, and leaves the logout control a fixed 44-pixel square. In the synthetic long-admin-email fixture at 320 × 568, the header height fell from 219.27 to 97.19 pixels.
- **Document actions were too small for touch.** View, Download, access and delete disclosures, revoke, audit filters and navigation now have at least 44-pixel target dimensions. At 320 pixels wide, the View control increased from 20.16 to 44 pixels high. Mobile form controls use 16-pixel text. Redundant title links retain their inline presentation alongside an equivalent full-size View control.
- **The phone login form followed the decorative photo.** The form now comes first in DOM order and in the phone layout; named grid areas preserve the desktop composition. A compact narrow-screen heading and spacing move the login button's bottom edge from 711.70 to 460.48 pixels at 320 × 568.
- **Tablet document controls were compressed by the upload sidebar.** The workspace and reader stack at widths up to 900 pixels, with the upload shortcut available throughout that range.

Verification used Chromium Headless Shell 156 with Playwright and synthetic stress fixtures: seven page types across 14 viewport sizes, totaling 98 rendered states. There were no page-wide overflow, undersized action-target, mobile-font, sharing-control alignment or tablet-stacking failures. The audit measured 1,240 action targets and separately recorded 56 redundant document-title links with an equivalent full-size View control. Keyboard operation of the native disclosures, visible focus, skip navigation and reduced motion passed.

All 108 existing tests passed on disposable PostgreSQL 17.12. Ruff lint and format checks passed. A separate browser run used two disposable local accounts to verify upload, view-only sharing, permission upgrade, exact-byte download, immediate revocation, scoped audit filtering, chain verification, confirmed deletion with retained owner history, logout and login. The full viewport matrix is simulated; hosted verification, a physical second device, and Safari/Firefox checks remain outside this pass.
## 12. Minimalist interface with OpenAI Codex, 11 December 2026

After the earlier design experiments were reverted, the user requested a new minimalist interface and a localhost preview before any GitHub push. Codex introduced a graphite, white, and vermilion design across the public homepage, authentication, workspace, document reader, audit history, and error pages. CSS document artwork replaces the vault photograph visually. System typography and CSS-only motion avoid external fonts and client-side JavaScript. Reduced-motion preferences disable animation. A fixed public homepage route renders the introduction for guests and preserves the document redirect for signed-in users.

Local verification passed 109 tests, 98 application layout cases, and 12 homepage viewport checks from 320px to 1920px. Separate browser checks verified upload, view-only sharing, downloaded file bytes, revocation denying the saved URL, audit integrity and filters, keyboard navigation, and reduced motion. The homepage navigation check initially used the previous design's login-link label; updating that test locator to the new visible label completed the check. No application script or CSP errors were observed. These checks used Chrome and synthetic users in a disposable local PostgreSQL database; they do not claim physical-device or Safari coverage. Screenshots and the walkthrough reflect this local revision, not a deployed release.

## 13. Connected workspace revision with OpenAI Codex, 11 December 2026

The user rejected the graphite-and-vermilion interface and requested a completely different visual version. Codex replaced the homepage with a centered blue-green composition and an interactive, explicitly labelled sample workspace. Native radio controls demonstrate view-only, download, and revoked states without modifying real permissions or requiring JavaScript. Desktop authenticated pages now use a vertical navigation sidebar; authentication uses a focused white card on a blue background. The mobile layout retains compact top navigation.

The revised local suite passed 109 tests. Browser checks covered 98 application layout cases and 12 homepage widths, the three illustrated permission states, keyboard controls, account entry points, reduced motion, and the real upload/share/download/revoke flow. Visual inspection found and corrected upload-form spacing and a mobile account-header wrap. Existing production routes and security behavior remain unchanged apart from the previously added guest homepage. Nothing was committed, pushed, deployed, or submitted.

## 14. Richer colour and motion refinement, 11 December 2026

At the user's request, Codex replaced the pale homepage treatment with deep navy, cyan highlights, and saturated blue, teal, and indigo feature panels. Workspace accents, authentication surfaces, and button gradients were strengthened. CSS-only ambient lighting, panel entrances, hover highlights, and disclosure transitions respect reduced-motion preferences. The changes remain local for review.

The targeted browser verification passed all 110 responsive layout cases, the interactive permission example, keyboard controls, reduced motion, and the full upload/share/download/revoke/audit flow. This refinement changes CSS and the browser theme colour; the 109-test application suite was last run for the preceding connected-workspace revision. Screenshots and the walkthrough were refreshed to match.

## 15. Approved UI integration, 11 December 2026

At the user's approval, Codex integrated the approved navy-and-cyan interface on top of remote commit 6b7b24a. The remote history and engineering notes were preserved. Conflict resolution retained the redesigned layout while carrying forward touch-target sizes, long-account truncation and tooltip, tablet stacking, mobile form text, and accessible login labelling.

Before committing, all 109 tests passed on disposable PostgreSQL 16; Ruff lint and formatting passed. Chromium checks passed 98 application layout cases plus 12 homepage viewport cases, keyboard controls, reduced motion, and a real two-account local upload, view grant, exact-byte download, revocation and audit flow. GitHub Actions and hosted deployment checks follow the push; this entry does not claim their results in advance.
