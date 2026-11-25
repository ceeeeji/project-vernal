# Vernal Phase 2D Revision — Proposed Minimal Registration

**Status:** Backend contract prepared and unit-tested; PostgreSQL migration
and live browser/SMTP/reCAPTCHA testing must be performed locally.

## Scope
This follows the *proposed* three-step frontend registration design, not
formal instructor approval to waive the original handout's ID, address,
and system-specific fields.

**New POST /api/auth/register input** (all listed fields required except
`captcha_token` and `website`, which are validated at runtime):

```json
{
  "first_name": "Juan",
  "family_name": "Reyes",
  "birthdate": "2000-04-12",
  "username": "juan123",
  "email": "juan@example.com",
  "password": "ValidPassword123!",
  "password_confirmation": "ValidPassword123!",
  "security_questions": [
    {"question_number": 1, "answer": "Bantay"},
    {"question_number": 2, "answer": "James"},
    {"question_number": 3, "answer": "Teacher"}
  ],
  "privacy_consent": true,
  "captcha_token": "GOOGLE_RECAPTCHA_V2_TOKEN",
  "website": ""
}
```

The `age` field is *not* accepted or stored; the server calculates eligibility
from birthdate, using Philippine time. Registration must be rejected for under-18s.
`website` is an invisible honeypot. A real CAPTCHA token is still required.

Registration returns `challenge_id`, `expires_at`, and `next_resend_at`.
No user-facing ID Number or address is used.

**POST /api/auth/verify-registration**
```json
{"challenge_id":"UUID-FROM-REGISTRATION","otp":"123456"}
```

**POST /api/auth/resend-registration-otp**
```json
{"challenge_id":"LATEST-UUID","captcha_token":"NEW-VALID-CAPTCHA-TOKEN"}
```

All three POSTs require the `X-CSRF-Token` issued by `GET /api/auth/csrf`
and the matching HttpOnly cookie. Configure frontend integration to use a
same-origin Next.js API proxy/rewrite if possible; direct cross-origin fetches
need additional explicit CORS/cookie configuration.

## Safety checks before applying the migration

1. **Back up `vernal_db` in pgAdmin** before changing its schema.
2. Open pgAdmin's Query Tool on **vernal_db**, not another database, and run:
   `SELECT COUNT(*) FROM public.users;`
3. **If it reports anything other than 0, stop.** The migration intentionally
   refuses to rewrite existing users' identifiers. A separate data-preserving
   migration would be needed.
4. Stop your local Uvicorn server while merging files/migrating.
5. Merge the `backend/` contents of the patch with your project. Do **not**
   replace your real `.env`, delete your existing database, or reapply old zips.
6. From `vernal/backend`, with `.venv` activated:
   ```
   python -m pytest -q
   python -m alembic upgrade head
   python -m alembic current
   ```
   Expect **104 passed** (local isolated tests), then `20261118_03 (head)`.
   Do not run `alembic downgrade` for this schema change.
7. Restart FastAPI:
   ```
   python -m uvicorn app.main:app --reload
   ```
   Inspect `http://127.0.0.1:8000/docs`.

## Changes
- Internal PostgreSQL UUID is the account primary key; former formatted
  `id_number` is no longer collected.
- All account-related foreign keys reference that UUID.
- `users` has only the proposed first name, family name, and birthdate
  among the personal-information fields; formerly required address and
  middle-name/extension columns are removed when there are no users.
- Registration validates username 6–20, password 8–64 + strength, 18+ age,
  selected three distinct security questions, and privacy consent.
- Existing hashed answers/passwords, OTP issuance/verification/resend,
  server-side reCAPTCHA, honeypot, CSRF, and activity logging are retained.
- The OTP challenge UUID identifies the account during verification/resend;
  no human-entered ID, email, or username is needed at those steps.
- OTP verification locks user row before challenge to avoid a lock-order
  inversion with resend.

## Not finished / must not claim complete
- Instructor acceptance of this simplified registration field list is pending.
- `PRIVACY_NOTICE_VERSION` remains `draft-v1`: publish the real Privacy
  Notice, version it, and confirm necessary data collection/retention.
- Real Google reCAPTCHA token + browser cookie/CSRF integration is not tested.
- Actual SMTP email delivery is not confirmed by the automated tests.
- Login, IP block/lockout, recovery, admin dashboard, and monitoring script
  remain separate future phases.
- This patch's Alembic SQL was rendered offline, but has not been executed
  against your local PostgreSQL instance from this environment.

## Sharing with the frontend conversation
Supply this patch's `backend/openapi.json` (or the freshly served
`http://127.0.0.1:8000/openapi.json` after applying the patch), plus the
request/response descriptions above. No `.env` or other private credentials.
