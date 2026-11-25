# Vernal Phase 2B — reCAPTCHA v2 and registration honeypot

**Scope:** Backend security functions and tests. No vault or frontend changes.
**Important:** The full anti-bot protection is **not yet integrated** into
registration, login, or forgot-password API endpoints. Do not mark handout
protection S7/F6 (CAPTCHA) or S8 (honeypot) complete end-to-end yet.

## Install

Copy the files from this ZIP into the existing `vernal/backend`, merging paths.
The patch updates `app/config.py` and `.env.example`; it does **not** include
or replace your local `backend/.env`. Before replacing `app/config.py`, merge any
changes you may have made to that file since Phase 1B.

Your `backend/.env` (not `.env.example`) needs:

```dotenv
RECAPTCHA_SECRET_KEY=your_private_v2_secret
RECAPTCHA_ALLOWED_HOSTNAMES=localhost
```

Never paste your secret into chat, put it in `NEXT_PUBLIC_` variables, or commit
it. Your site's public key belongs in the Next.js `.env.local` as
`NEXT_PUBLIC_RECAPTCHA_SITE_KEY=...` (frontend chat handles the checkbox).

Run from `vernal/backend` with the virtual environment activated:

```bat
python -m pip install -r requirements.txt
python -m pytest -q
```

No migration is required. You do not need to restart or reconfigure PostgreSQL.

## How it will be used when auth endpoints are added

On **registration**:
1. Reject if hidden `website` form field is non-empty (no field-specific error).
2. Verify submitted CAPTCHA token using `verify_registration_antibot`.
3. Refuse registration on failure, logging `CAPTCHA_FAILED` when applicable.
4. Continue with validated registration and OTP only on success.

On **login** and **forgot password**:
1. Verify submitted CAPTCHA token using `verify_recaptcha_v2`.
2. Refuse the request before checking account/password if invalid.
3. Write `CAPTCHA_FAILED` security event with timestamp, IP, and user-agent.
4. Continue only on success.

The developer must call these functions **in every relevant request handler**,
not just hide a button on the frontend. In particular, don't create public
test routes that accept CAPTCHA tokens and discard them before authentication;
Google tokens are single-use.

## Behavior and verification

- Verifies responses with Google's HTTPS `siteverify` endpoint on the server.
- Checks `success`, the expected `hostname` and that no error codes are present.
- Rejects tokens that are missing, invalid, expired, duplicated or unconfigured.
- Rejects Google failures and network issues (fail closed).
- Rejects over-quota responses, even if Google sets `success: true`.
- Does not log tokens, secrets, or Google request bodies.
- Honeypot `website` must be empty; populated or whitespace-only values reject.
- No database schema changes.

Local tests simulate Google using `httpx.MockTransport`; they **do not** prove
end-to-end CAPTCHA operation with the live Google service and real browser.
A live integration test is needed after the Next.js widget is connected.

## Frontend handoff (separate conversation)

Send `captcha_token` from the reCAPTCHA v2 widget when submitting
registration, login and forgot password. On registration only, include a hidden
`website` string input kept empty by ordinary users. Never expose the secret
key in browser JavaScript. Obtain a new token after each failed request.

## README security evidence status

- CAPTCHA/F6/S7: **Verifier tested in isolation**, not end-to-end completed.
- Honeypot/protection 8: **Detection tested in isolation**, not yet wired to register.
- Activity log/protection 9: `CAPTCHA_FAILED` event planned for the request handlers.
