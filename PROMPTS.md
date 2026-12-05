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
