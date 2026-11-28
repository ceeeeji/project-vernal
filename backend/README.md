# vernal — Backend

FastAPI service for the IT 107 secure registration, authentication and monitoring project. This document describes the consolidated backend, including the signed-in password-change and middle-initial updates (Alembic revision `20261126_07`).

For frontend setup and the project overview, see [the root README](../README.md).

## 1. Local setup (Windows Command Prompt)

Install Python and PostgreSQL first. Use the existing project virtual environment if one is already configured. From the repository root:

```bat
cd backend
py -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
```

Skip `py -m venv .venv` when reusing an existing virtual environment. Do not overwrite an existing working `.env`.

### Create the PostgreSQL database

For a fresh installation, connect to PostgreSQL as its administrator using pgAdmin. Create a login role named `vernal_app` with a locally chosen password using **Login/Group Roles → Create → Login/Group Role**. Enable login, but do not grant superuser privileges. Then create a database named `vernal_db` with `vernal_app` as its owner. The local migration account needs permission to create its tables and other schema objects.

For the academic local setup, one database role can own and access the schema. In a production deployment, use distinct migration and least-privilege runtime roles; table ownership permits overriding triggers.

### Configure environment variables

Copy the sample configuration only for a new setup:

```bat
copy .env.example .env
```

Open `backend/.env` in your editor. The table below lists the active configuration names; the sample file may still default to reCAPTCHA, so explicitly select Turnstile for the current frontend.

| Variable | Local setting / purpose |
| --- | --- |
| `APP_ENV` | `development` for local HTTP testing |
| `DB_HOST` | `127.0.0.1` |
| `DB_PORT` | `5432` |
| `DB_NAME` | `vernal_db` |
| `DB_USER` | `vernal_app` |
| `DB_PASSWORD` | Private password for the PostgreSQL role |
| `CAPTCHA_PROVIDER` | `turnstile` |
| `TURNSTILE_SECRET_KEY` | Private Cloudflare widget secret |
| `TURNSTILE_ALLOWED_HOSTNAMES` | `localhost,127.0.0.1` (match the configured widget and actual frontend hostname) |
| `OTP_HMAC_KEY` | Independent 32-byte random key, represented by 64 hexadecimal characters |
| `VAULT_ENCRYPTION_KEY` | A different independent 32-byte random key, represented by 64 hexadecimal characters |
| `SMTP_HOST` | `smtp.gmail.com` for Gmail |
| `SMTP_PORT` | `587` for STARTTLS |
| `SMTP_SECURITY` | `starttls` (or `ssl` with the matching provider port) |
| `SMTP_USERNAME` | SMTP account address |
| `SMTP_PASSWORD` | Private SMTP credential, e.g. Gmail App Password |
| `SMTP_FROM_ADDRESS` | Authorized sender address |
| `PASSWORD_RESET_URL` | `http://localhost:3000/forgot-password` |
| `ALLOW_SECURITY_DEMO_MODE` | `false` for normal operation; enable locally only when needed |
| `DEMO_IP_FAILURE_THRESHOLD` | `3` by default for the development-only demonstration policy; normal threshold remains 10 |

The alternative reCAPTCHA settings (`RECAPTCHA_SECRET_KEY`, `RECAPTCHA_ALLOWED_HOSTNAMES`) are used only if the backend provider is switched to reCAPTCHA and the frontend is configured accordingly.

For a new installation, run the following command **twice**, once for each independent key, and store the two different results in the corresponding private `.env` entries:

```bat
python -c "import secrets; print(secrets.token_hex(32))"
```

Do not post, commit or reuse these values across purposes. Preserve the existing encryption key if notes have already been stored. A new key cannot decrypt old ciphertext without a migration using the old key.

### Apply migrations and start the API

```bat
python -m alembic upgrade head
python -m alembic current
python -m app.check_registration_schema
python -m uvicorn app.main:app --reload --no-proxy-headers
```

The latest reviewed source expects `20261126_07 (head)`. The schema check is read-only and checks selected structural features and migration alignment; it does not prove every database constraint or runtime behavior is correct.

| URL | Purpose |
| --- | --- |
| `http://127.0.0.1:8000/api/health` | Health check |
| `http://127.0.0.1:8000/docs` | Swagger UI |
| `http://127.0.0.1:8000/redoc` | API reference |
| `http://127.0.0.1:8000/openapi.json` | Current machine-readable API contract |

To save the specification from the running service in a second terminal:

```bat
curl.exe http://127.0.0.1:8000/openapi.json -o openapi.json
```

## 2. Alternative: restore the submission database

For inspecting the submitted fixtures rather than starting from empty migrations, create a **separate, empty** database named `vernal_submission_db`, owned by the intended local database role. From a terminal with PostgreSQL's `psql` available on PATH, while in `backend/`:

```bat
psql -h 127.0.0.1 -U vernal_app -d vernal_submission_db -v ON_ERROR_STOP=1 -f ..\database\vernal_submission.sql
```

Enter the database-role password at the prompt; never include it in the command. If `psql` is not on PATH, use the full path to `psql.exe` in PostgreSQL's `bin` folder. The sanitized dump includes the migration marker `20261126_07`; it should be checked after restore rather than applied on top of an already migrated database. Point `DB_NAME` to the restored database only if you intentionally want to use it, then restart the backend.

The fixture users have unknown synthetic credentials and non-deliverable example inboxes. Register fresh test users with accessible email addresses for interactive tests. The dump is not a backup of real activity. An actual restore has not been verified in the documentation preparation environment.

## 3. API groups

All routes below are relative to the backend origin. For exact payload fields, status codes and response schemas, use the current OpenAPI specification.

| Method and path | Purpose |
| --- | --- |
| `GET /api/auth/csrf` | Issue pre-login CSRF token and signature cookie |
| `POST /api/auth/registration-availability` | CAPTCHA-protected identifier availability check |
| `POST /api/auth/register` | Create pending account and send registration OTP |
| `POST /api/auth/verify-registration` | Activate account after OTP verification |
| `POST /api/auth/resend-registration-otp` | Request a replacement registration code |
| `POST /api/auth/login` | Verify credentials and CAPTCHA, issue login OTP |
| `POST /api/auth/verify-login` | Verify OTP and establish authenticated session |
| `POST /api/auth/resend-login-otp` | Request replacement login OTP |
| `GET /api/auth/me` | Read session identity, role and deadline |
| `GET /api/auth/session-csrf` | Issue session-bound CSRF credentials |
| `POST /api/auth/session/activity` | Record intentional activity and update idle deadline |
| `POST /api/auth/logout` | Revoke current session |
| `POST /api/auth/forgot-password` | Start recovery and return question options |
| `POST /api/auth/recovery/answer` | Verify answer and issue reset OTP |
| `POST /api/auth/recovery/resend` | Resend reset OTP |
| `POST /api/auth/recovery/verify` | Verify reset OTP and issue temporary reset grant |
| `GET /api/auth/recovery/status` | Check reset grant authorization |
| `POST /api/auth/recovery/change-password` | Reset password and revoke sessions |
| `POST /api/auth/password-change/start` | Check current password and issue signed-in change OTP |
| `POST /api/auth/password-change/resend` | Replace signed-in password-change OTP |
| `POST /api/auth/password-change/complete` | Verify OTP, change password and revoke sessions |
| `GET /api/admin/monitoring` | Read-only administrator statistics and activity logs |
| `GET /api/admin/security-demo` | Read effective security policy and demo settings |
| `PUT /api/admin/security-demo` | Save authorized development-only demo configuration |
| `GET /api/vault/note` | Read the authenticated owner's private note |
| `PUT /api/vault/note` | Create or replace the note; empty text clears its contents |

Pre-login writes use the CSRF token from `/api/auth/csrf`; authenticated writes use `/api/auth/session-csrf`. Requests must include the matching cookies. The Next.js proxy forwards these requests from the frontend origin. The reset-grant cookie authorizes recovery password replacement, not login. Never log passwords, answers, OTP values, cookies or decrypted notes.

## 4. Normal security policy

| Parameter | Normal value |
| --- | --- |
| Username | 6–20 ASCII letters/digits; starts with a letter |
| Password | 8–64 characters; Weak rejected |
| First and family names | 2–50 characters |
| Middle initial | Optional, one letter when provided |
| Minimum registration age | 18 years (server-calculated, Asia/Manila) |
| Security questions | Three distinct choices from eight; answers 2–50 characters |
| Forgot Password link | After 2 local generic login failures |
| Account lockout tiers | 3 / 6 / 9 failures → 15 / 30 / 60 seconds |
| IP block | 10 authentication failures in 10 minutes; block for 10 minutes |
| Email OTP | 6 digits, 5-minute lifetime, single use |
| Incorrect OTP limit | 3 attempts |
| OTP resend | 60-second cooldown; up to 3 resends in 15 minutes; shared cap of 4 total sends per account in that window |
| Session idle timeout | 15 minutes |
| Recovery request and reset grant | 5 minutes each |
| Password history | Current and two preceding passwords |
| Encrypted note | Up to 1,000 characters |

Password strength uses length and character categories (lowercase, uppercase, digit, other). A valid-length password is Strong at 12 or more characters with at least three categories, Medium at three or more categories or 12 or more characters with at least two categories, otherwise Weak.

Argon2id uses a time cost of 2, memory cost of 19 MiB and parallelism of 1 for password and normalized security-answer hashing. OTP digests use keyed HMAC instead of a plain fast hash. Session and reset grant tokens are high-entropy opaque values; only digests are stored. Notes use AES-256-GCM with a random 96-bit nonce and authenticated data bound to the owner's UUID.

## 5. Database structure

The reviewed schema includes 13 application tables and the Alembic version table:

| Table | Responsibility |
| --- | --- |
| `users` | UUID account identity, profile, role, password hash, consent and email verification |
| `authentication_answers` | Hashed answers associated with chosen questions |
| `account_security_states` | Consecutive failures, lockout tier and deadline |
| `otp_challenges` | Purpose-bound OTP digests, attempts and expiry |
| `ip_blocks` | IP restrictions and window information |
| `security_sessions` | Session token digests, activity, idle expiry and revocation |
| `password_history` | Recent password hashes |
| `password_reset_grants` | Temporary password-reset authorization digests |
| `recovery_requests` | Short-lived recovery question requests |
| `activity_logs` | Append-only security events |
| `security_flags` | Deduplicated suspicious activity findings |
| `security_demo_config` | Singleton development demonstration settings |
| `vault_notes` | Owner-bound encrypted note and update timestamp |
| `alembic_version` | Applied migration revision |

Case-insensitive unique indexes protect usernames and email addresses. Foreign keys link account-related records. PostgreSQL triggers reject activity-log UPDATE, DELETE and TRUNCATE operations. Owners and superusers can override these protections; separate runtime privileges are necessary for production.

## 6. Administrator and demonstration mode

Register and verify a dedicated local test account normally. In pgAdmin, connected to the correct local database as its authorized operator, promote only that account (replace the example username):

```sql
UPDATE public.users
SET role = 'admin'
WHERE username = 'yourtestadmin'
  AND role = 'user'
  AND verified_at IS NOT NULL;

SELECT username, role, verified_at IS NOT NULL AS email_verified
FROM public.users
ORDER BY role, username;
```

Log in using the normal password, CAPTCHA and email OTP. The monitoring dashboard is available at `/admin/monitoring` on the frontend. Public registration cannot choose the administrator role.

For local demonstrations only, set `ALLOW_SECURITY_DEMO_MODE=true` with `APP_ENV=development`, restart the API, then use `/admin/security-configuration` to enable and save demo timers. The nine timer values can be configured between 1 and 3,600 seconds. With the default three-failure demo threshold, the IP counting window is kept at least 600 seconds by the effective policy, so the saved and effective values may differ. The normal policy is unchanged, and existing absolute deadlines are preserved. Existing authenticated admin sessions are not automatically revoked merely because an IP ban is triggered; new admin logins are not exempt. Keep a separate admin browser session for controlled demonstrations. Disable the mode and permission afterward.

## 7. Monitoring and diagnostics

Run from `backend/` with the virtual environment activated:

```bat
python -m app.monitor
```

The CLI scans the last 24 hours of events and records the following patterns:

| Pattern | Rule |
| --- | --- |
| `IP_OVER_THRESHOLD` | At least 10 recorded authentication failures from one IP over the scan interval |
| `ACCOUNT_TARGETED` | Authentication failures for an identifier from at least 3 distinct IPs |
| `OTP_GUESSING` | At least 5 recorded OTP failures for an account within a rolling 10-minute window |
| `OFF_HOURS_LOGIN` | Successful login between 00:00 and 05:00 Philippine time (05:00 excluded) |

The scan uses normal thresholds, independent of the demonstration timer configuration. It deduplicates by pattern, target and Manila calendar date. The 24-hour scan rule is distinct from the live 10-minute IP blocking window. The script is not an HTTP endpoint; it must be invoked separately to generate new flags. The dashboard shows daily summary counts, a 24-hour failed-login chart, top five IPs, flags and up to 50 filtered events, with passive refresh approximately every 60 seconds.

Sanitized backend diagnostics are written under `backend/logs/`. Do not publish these logs. Never log raw request bodies, SQL parameter values or authentication secrets. If PostgreSQL error logging is configured separately, verify it also avoids exposing sensitive values.

## 8. Tests and troubleshooting

```bat
python -m pytest -q
python -m app.check_registration_schema
python -m app.check_db
```

The consolidated backend previously reported 343 passing tests locally, before subsequent patches and features. Run the suite against the current checkout and use that actual output as the current result; this README does not claim a new test run.

| Problem | What to check |
| --- | --- |
| `No module named pytest` | Activate `.venv` and install `requirements.txt` |
| `Could not import module "main"` | Run from `backend/` using `app.main:app` |
| Database connection failure | PostgreSQL service, database name, role and private password |
| Schema revision mismatch | Verify target DB and apply the appropriate Alembic migration; do not reset live data |
| CAPTCHA rejected | Matching site/secret key pair, allowed hostname, expected action and fresh token |
| OTP not received | SMTP configuration, reachable inbox, spam folder, cooldown and send limits |
| 401 | Missing, invalid or expired authentication; verify the account and session |
| 403 | CSRF or authorization check failed |
| 429 | Rate restriction; respect Retry-After if provided |
| Vault note unavailable | Correct independent encryption key and matching stored ciphertext |

## 9. Security boundaries and maintenance

- Keep development-only settings disabled outside local testing; production requires HTTPS and verified trusted-proxy handling. The local `--no-proxy-headers` option avoids blindly trusting client-supplied forwarding headers; it does not establish a production proxy policy.
- Store real credentials only in private environment files. Commit `.env.example` with placeholders, not actual `.env` files. Review Git history and rotate accidentally exposed credentials.
- Recovery uses decoy questions and generic failures, but knowledge of a person's registered questions may still reveal account existence. Registration availability deliberately exposes limited availability information and is protected by CAPTCHA and rate restrictions.
- Alerts are best-effort email notifications. Real SMTP, browser and concurrency tests should be repeated when configuration changes.
- The private note is server-side encrypted storage, not end-to-end encryption. Sample vault credential entries are frontend-only demonstrations. Do not store real secrets in them.
- The academic implementation does not establish production privacy compliance or an automated retention/deletion policy. Use synthetic data for submissions; keep actual account records and test inboxes private.
