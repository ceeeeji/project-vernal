# Vernal — consolidated security implementation (Phases 4, 5, 6A)

Baseline: `vernal_1126v3.zip` plus Phase 3H.1–3H.3 patches. The original 330 automated tests and 13 new tests passed in a disposable test environment (Python 3.13, SQLite adapters, simulated email/CAPTCHA). This is not a production security certification. Live PostgreSQL, SMTP, CAPTCHA, frontend and concurrency verification are still required.

## What is included
- Recovery: username and CAPTCHA, three registered questions (deterministic decoy questions for unknown accounts), one-use question ticket, shared account/IP failure limits, password-reset OTP/resend, one-use five-minute HttpOnly grant, password history (current and two preceding passwords), password change email, and revocation of all sessions and unused reset/login OTPs.
- Administrator monitoring: admin-only read-only endpoint, today summary, 24-hour login-failure chart, five top IPs and current block status, flags, latest 50 filtered events, and access audit.
- CLI monitor: four required patterns over last 24 hours; deduplicated by Manila calendar day; fixed normal threshold of 10 and OTP window of ten minutes, independent of demonstration mode. No browser route.
- Minimal encrypted vault note: one owner-only note, up to 1000 characters, AES-256-GCM with random 96-bit nonce and owner-bound authenticated data. No general credential vault, no sharing, no admin bypass.
- PostgreSQL append-only trigger for UPDATE, DELETE and TRUNCATE; safe error responses and rotating sanitized local diagnostics.
- Migration `20261126_05`, API contract `openapi.json`, frontend handoff, consolidated testing checklist and design notes.

## Install once (Windows, VS Code Command Prompt)
1. Back up your database using pgAdmin and make a local backup of your current backend source. Do not upload the backup; it can contain sensitive data. Disable demo mode through the current admin interface and save before stopping FastAPI. Stop backend with Ctrl+C.
2. Extract the ZIP into `C:\Users\cee jay\Documents\0vernal\vernal` and merge the `backend` folder, replacing matching source/test files. This package contains no `.env`, `.venv`, database dump, frontend, or real keys. Keep your existing `.env` and `.venv`. If you've edited the backend after Phase 3H.3, review the diff before overwriting.
3. Open VS Code terminal (Command Prompt) in the backend folder:

```bat
cd /d "C:\Users\cee jay\Documents\0vernal\vernal\backend"
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
```

4. Generate a **new independent** encryption key locally (do not reuse OTP_HMAC_KEY):

```bat
python -c "import secrets; print(secrets.token_hex(32))"
```

Add `VAULT_ENCRYPTION_KEY=` followed by that generated 64-character hex value to `backend/.env` (one line; no duplicates). Keep the existing database, SMTP, CAPTCHA, OTP keys. Keep the encryption key safe; losing it makes encrypted notes unrecoverable. Do not share, commit or replace it after data is encrypted. If any real credentials were ever committed, rotate them and address Git history before submission.

5. Run the migration and regression tests:

```bat
python -m alembic current
python -m alembic upgrade head
python -m app.check_registration_schema
python -m pytest -q
```

Expected migration head `20261126_05`; schema diagnostic should show trigger enabled and zero differences. Local test reference: 343 passed. Stop if migration or tests fail; do not reset the database or rerun destructive SQL. `20261126_05` adds two tables and a trigger; it does not replace your existing users or password hashes. It needs table-owner/DDL privileges on the local database. Do not downgrade once notes exist: downgrade drops both new tables and the trigger.

6. Start backend using the existing local command:

```bat
python -m uvicorn app.main:app --reload --no-proxy-headers
```

7. Run the monitoring script in a second activated terminal:

```bat
python -m app.monitor
```

The monitor will detect only patterns actually present in the last 24 hours; zero flags is valid. Run after generating controlled test events. No script URL exists. Run it manually for demo; optionally schedule this same command every 15 minutes using Windows Task Scheduler with backend working directory and full path to `.venv\Scripts\python.exe`.

8. Give `openapi.json` and `FRONTEND_INTEGRATION.md` to the frontend conversation. Keep existing registration/login/demo configuration. Update the frontend proxy for new API prefixes; preserve cookies and CSRF.
9. Run the consolidated `LIVE_SECURITY_TESTS.md` once frontend integration is complete. Do not mark untested behavior as passed.

## Important limitations and decisions
- The handout asks for actual registered questions and identical behavior for non-existent accounts. Decoy questions and dummy Argon2id verification reduce obvious username enumeration but cannot guarantee indistinguishability (someone who knows a user's chosen questions may distinguish them). Recovery is protected by CAPTCHA, shared lockout/IP counters, and email OTP. A correct answer can reveal that the account is recoverable. If strict enumeration resistance is required, ask instructor to permit email ownership proof before revealing questions. Login still returns generic credential failure.
- The lockout UI countdown and disabled controls must not expose actual account-specific state to an unauthenticated attacker. Preserve existing server enforcement; any frontend countdown inferred from local failures is advisory only. Confirm this compromise with instructor.
- Private vault note is the proposed system-specific sensitive field, not a substitute for approval of the four registration fields or reduced core fields. Confirm proposal and CAPTCHA provider approval; the handout originally calls for Google reCAPTCHA v2. Both providers are implemented, one selected at a time.
- PostgreSQL trigger prevents ordinary mutations but owners/superusers can disable or drop it. Production should use separate restricted runtime and migration roles (SELECT/INSERT only on activity_logs, no ownership/DDL, no truncate/delete/update grants); do not change your local role privileges blindly. Existing activity log FK uses SET NULL: deleting a user with retained logs is intentionally prevented by the trigger. Decide retention/deletion/anonymization policy before real deployment. No automated retention or recovery-row cleanup is provided.
- SMTP notifications are best-effort after commit for alerts; no durable delivery queue. OTP send/commit is synchronous; real SMTP and failure behavior need testing. No test secrets or SMTP credentials are included.
- Backend includes API security headers; Next.js must add them to frontend pages. JSON strings are not HTML; frontend must render them as text and avoid unsafe HTML injection. No actual browser XSS test performed here.
- Development-only demo permission remains governed by existing settings, existing absolute deadlines are preserved. Do not enable in production. Restore normal policy after demo tests. Production HTTPS, secure cookies, trusted reverse proxy/client IP handling, and multi-client PostgreSQL concurrency remain unverified.
- AES encryption protects database contents without the key, not against someone controlling the running server; no end-to-end or zero-knowledge claim. One note is deliberately the smallest feature. Use dummy data during demonstration.
- The original documentation, privacy notice, registration field decisions, actual test evidence, and Git history review still require your participation. No claim of 100% compliance is made.
