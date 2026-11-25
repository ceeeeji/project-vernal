# Vernal — Phase 2D: Registration security API

This patch was built against the `backend.zip` supplied on November 17, 2026, with Alembic at `20261117_02 (head)`. **No new database migration is required.** It adds API integration for core registration, registration OTP verification, and OTP resend, while leaving the vault and frontend unchanged.

## Install (Windows / VS Code)

1. Extract `vernal_phase2d_registration_api_patch.zip`.
2. **Merge** the included `backend/` folder into the existing `vernal/backend/` folder. Replace only the named Python source files; do not delete the existing folder.
3. Do **not** overwrite `backend/.env`, `alembic/`, `models.py`, or your existing tests.
4. Verify `backend/.env` already contains real values for `DB_*`, `OTP_HMAC_KEY`, `RECAPTCHA_SECRET_KEY`, and `SMTP_*`. Keep them private. `RECAPTCHA_ALLOWED_HOSTNAMES=localhost` is suitable if your test widget runs on localhost.
5. From a terminal inside `vernal/backend` with `(.venv)` activated, run:

   ```bat
   python -m pip install -r requirements.txt
   python -m pytest -q
   ```

   Expected from the supplied source snapshot: **101 passed**. The optional Starlette/httpx deprecation warning may still appear.
6. If Uvicorn is running with `--reload`, it should restart on changed files. Otherwise start it:

   ```bat
   python -m uvicorn app.main:app --reload
   ```

7. Visit `http://127.0.0.1:8000/docs` to see the API routes; the live registration request **cannot succeed with a fake CAPTCHA token**.

   For an independent SMTP-only check using **an inbox you own**, use the existing command:

   ```bat
   python -m app.check_smtp your-own-email@example.com
   ```

   It sends a harmless test email (not an OTP). It is optional and requires your existing SMTP configuration.

**Do not run `alembic downgrade` or recreate the database.** Current migration remains `20261117_02 (head)`.

## Endpoints (all under `/api/auth`)

| Method | Route | Behavior |
|---|---|---|
| GET | `/csrf` | Returns a fresh CSRF token and sets an HttpOnly signed cookie. |
| POST | `/register` | Requires CSRF and a valid Google reCAPTCHA v2 token. Validates all currently defined *core* fields, checks the honeypot and unique identifiers, saves hashed secrets and an inactive account, emails a 6-digit OTP. Returns a `challenge_id`. |
| POST | `/verify-registration` | Requires CSRF; checks the challenge and six-digit code, including expiry, failed-attempt cancellation and single-use. Activates the account only after successful verification. |
| POST | `/resend-registration-otp` | Requires CSRF, a new valid reCAPTCHA token, account ID and latest `challenge_id`. Enforces the per-account OTP cooldown and resend limits, even when the previous code expired. Returns a new `challenge_id`. |

### CSRF request flow

1. `GET /api/auth/csrf` using the same API origin you will use for subsequent calls.
2. Keep the automatically-set HttpOnly cookie. Take `csrf_token` from the JSON response.
3. Send `X-CSRF-Token: <csrf_token>` on every POST above, with the same cookie attached.

The token is HMAC-signed using the existing `OTP_HMAC_KEY` with a **different domain prefix**, expires server-side after one hour, and does not authenticate a user. For a React/Next.js frontend, use a same-origin `/api` proxy or carefully designed cookie/CORS configuration; `localhost` and `127.0.0.1` are different hosts. The site key belongs only in the frontend; the reCAPTCHA secret belongs only in the backend.

### Registration request JSON

Core fields required by the handout (names match the existing Phase 2A Pydantic schema):

```json
{
  "id_number": "2026-0147",
  "first_name": "Juan",
  "middle_name": "Carlo",
  "family_name": "Reyes",
  "name_extension": null,
  "birthdate": "2000-04-12",
  "street": "Purok 3",
  "barangay": "San Isidro",
  "municipality_city": "Butuan",
  "province": "Agusan Del Norte",
  "country": "Philippines",
  "zip_code": "8600",
  "email": "your-inbox@example.com",
  "username": "juan123",
  "password": "ExamplePassword123!",
  "password_confirmation": "ExamplePassword123!",
  "security_questions": [
    {"question_number": 1, "answer": "Bantay"},
    {"question_number": 2, "answer": "James"},
    {"question_number": 3, "answer": "Teacher"}
  ],
  "privacy_consent": true,
  "captcha_token": "REAL_GOOGLE_RECAPTCHA_V2_TOKEN_FROM_CHECKBOX",
  "website": ""
}
```

All example identities/passwords are synthetic; don't use them for a real account. The `website` field is a visually hidden honeypot: a real client leaves it blank. The actual CAPTCHA response comes from the frontend widget; never send the Google secret key to the client.

Verification request:

```json
{"id_number":"2026-0147","challenge_id":"UUID_RETURNED_FROM_REGISTER","otp":"123456"}
```

Resend request:

```json
{"id_number":"2026-0147","challenge_id":"LATEST_UUID_FROM_REGISTER_OR_RESEND","captcha_token":"NEW_REAL_GOOGLE_TOKEN"}
```

The OTP values are sent only by SMTP. They are stored as keyed HMAC digests in PostgreSQL and never returned by the API.

## Security behavior and tests

- Registration, initial OTP issuance, security-answer hashes, initial password history, consent timestamp and audit events share **one database transaction**. If SMTP delivery fails before the commit, the entire registration rolls back; it doesn't leave a half-created account.
- Registration requires server-side reCAPTCHA, honeypot rejection, server-side field validation, a separate signed CSRF cookie/header pair, and database uniqueness constraints.
- `REGISTERED`, `OTP_SENT`, `ACCOUNT_VERIFIED`, `OTP_FAILED`, `CAPTCHA_FAILED`, and `CSRF_REJECTED` are recorded as appropriate. No plaintext password, security answer, OTP or private key is logged.
- Validation error responses omit user-provided `input` and `ctx` values so they do not echo secrets.
- `GET /api/auth/csrf` and auth responses are marked `Cache-Control: no-store`.
- New API-level tests use a **disposable SQLite test DB** and fake CAPTCHA/SMTP. They **do not prove** live Google, SMTP or PostgreSQL end-to-end behavior. The existing 86 tests remain; 15 new API tests bring the suite to 101 in the provided source snapshot.

## Still NOT complete under the handout

- Four system-specific registration fields, their per-field validation/messages and the **final published Privacy Notice** are not decided. The code records a placeholder `privacy_notice_version='draft-v1'`; do not treat this as privacy-law compliance or a production-ready registration system.
- UI integration with Next.js, including correct registration form fields, reCAPTCHA widget, CSRF header, and verification/resend countdown, is pending in the separate frontend conversation.
- Login OTP, account and IP lockouts, security alerts, password reset, authenticated session management, admin monitoring dashboard, CLI monitoring and AES-256 encryption remain future phases.
- A live PostgreSQL request with a real Google token and email inbox has not been run in this preparation environment. Validate it on your machine once the frontend form is connected.
- As in the original project, `vernal_app` is currently the database owner. For stronger append-only guarantees, separate the schema migration/owner role from a restricted runtime role before production; the current trigger can still be dropped by the owner.

## Modified / added files

- `backend/app/main.py` — router registration; security headers; sanitized 422 responses.
- `backend/app/database.py` — hide SQL bind parameters in error output.
- `backend/app/otp_security.py` — optional caller-managed transaction for atomic registration; standalone OTP behavior preserved.
- `backend/app/csrf.py` — new signed CSRF cookie/token verification and audit logging.
- `backend/app/registration_api.py` — new API endpoints.
- `backend/tests/test_registration_api.py` — new API tests, no real SMTP/Google/database writes.
- `backend/PHASE_2D_README.md` — these notes.

Do not upload `backend/.env`, `.venv`, PostgreSQL backups, test emails or any private keys to GitHub.
