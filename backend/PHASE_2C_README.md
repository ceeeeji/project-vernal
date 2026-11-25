# Vernal — Phase 2C: Email OTP Security

**Focus:** Instructor-required email OTP (registration, every login, password reset).
No password-vault features, and no public registration/login/reset endpoints are added here.

## New and changed files

- `app/otp_security.py` — secure six-digit OTP generation, keyed digests, issuance, rolling rate limits, single-use verification, three-wrong-entry cancellation, registration activation, activity log events.
- `app/otp_mailer.py` — encrypted SMTP delivery for the three OTP purposes, with expiry and required warning text.
- `app/check_smtp.py` — optional command-line test email (not an OTP; no DB writes).
- `app/models.py` — `OtpChallenge.is_resend` metadata, index.
- `alembic/versions/20261117_02_otp_resend.py` — adds only that column and index to existing `otp_challenges`.
- `app/config.py`, `.env.example` — private HMAC and SMTP configuration.
- `tests/test_otp_security.py`, `tests/test_otp_mailer.py` — security policy and mailer unit tests.
- `docs/SECURITY_PROTECTIONS.md` — current implementation/evidence notes.

## Install / test

1. Copy the contents of this ZIP's `backend/` into your existing `vernal/backend/` **without deleting your folder**.
2. Keep your existing `backend/.env` intact; never copy your real secrets into `.env.example`.
3. In Command Prompt under `vernal/backend`, with `.venv` active:

   ```bat
   python -m pip install -r requirements.txt
   python -m pytest -q
   python -m alembic upgrade head
   python -m alembic current
   ```

4. Expected tests: **86 passed** on an unmodified combined starter (Phase 1A through 2C).
5. Expected database migration: `20261117_02 (head)`.

The migration alters only the `otp_challenges` table and does not erase account data.
If you see a failure, do NOT reset/drop the database or run `alembic downgrade`.

## Private local settings (`backend/.env`)

Append these lines **using your real local values**:

```dotenv
OTP_HMAC_KEY=64_RANDOM_HEX_CHARACTERS
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_USERNAME=your-address@gmail.com
SMTP_PASSWORD=YOUR_GMAIL_APP_PASSWORD
SMTP_FROM_ADDRESS=your-address@gmail.com
```

Generate your own OTP HMAC key from Command Prompt:

```bat
python -c "import secrets; print(secrets.token_hex(32))"
```

Paste the output after `OTP_HMAC_KEY=` in `.env`. It must remain private.

For Gmail SMTP, use a dedicated App Password with two-step verification; **never** put your ordinary Gmail password in `.env`. No real secrets belong in `.env.example`, Git, screenshots, logs, or chat.

Optional real SMTP test to an inbox you control:

```bat
python -m app.check_smtp your-own-email@example.com
```

This **sends a real test email only**; it does not issue an OTP or require a test user.

## Behavior implemented and unit-tested

- OTP is exactly six ASCII digits, generated with `secrets`.
- Only an HMAC-SHA256 keyed digest (scoped to user, purpose, challenge ID) is stored. Six-digit OTPs are too short for safe unkeyed hashes.
- TTL: five minutes after issuance. Expired/used/superseded codes fail.
- Three incorrect submissions cancel the challenge, even if the correct code is entered afterward.
- Resending invalidates earlier active codes; previous codes fail.
- Global 60-second cooldown per account (across all three OTP purposes).
- At most **three resends in a rolling 15 minutes**, with an additional protective cap of four total sends per account in the window.
- Per-user DB row locking serializes issuance and verification; activity events `OTP_SENT` and `OTP_FAILED` are added, and successful registration OTP records `ACCOUNT_VERIFIED`.
- SMTP transport must use TLS (`starttls` or `ssl`); mail contains purpose, six-digit code, Philippine-time expiry and required warning.

## Still NOT complete

These are *service primitives*, NOT working registration/login/recovery endpoints:

- The application does not yet create registration records and then issue OTPs.
- No endpoint currently invokes `issue_otp` / `verify_otp`.
- No login session is created after verified OTP; no password reset grant yet.
- CAPTCHA has not been wired to those endpoints.
- We have **not** tested a real PostgreSQL OTP transaction or a live SMTP send in your environment. Unit tests use fakes and mocks.
- Dashboard audit integration still must supply IP and user agent when calling the service.

Do not mark the full OTP criterion or all 13 security protections **complete** until an end-to-end test on your own FastAPI + PostgreSQL + email setup succeeds.

## Notes for next phases

Registration should save an unverified user, then issue a registration OTP. Login must check username/password, CAPTCHA and lockouts **before** sending a login OTP, and must create the session **only after** OTP success. Password reset must verify the selected question and CAPTCHA before sending a reset OTP; success grants a short-lived one-time reset authorization.

`issue_otp` and `verify_otp` manage their own SQLAlchemy transactions and expect fresh `Session` instances. Never expose these functions to unauthenticated callers directly. Future API endpoints must prevent username enumeration and enforce abuse limits.
