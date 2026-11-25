# Phase 3A — Secure login foundation

This patch adds internal login services only. There is intentionally no public
`POST /api/auth/login` endpoint, no OTP issuance, and no session creation yet.
Do not connect a frontend to these services until the login orchestrator has
CSRF protection, rate limits and mandatory email OTP.

## Files

- `app/login_security.py` — bounded login request, case-insensitive username
  lookup, exact-password Argon2id verification, dummy hash for unknown accounts,
  verified-account gate, action-bound CAPTCHA verification and safe failure logs.
- `tests/test_login_security.py` — isolated credential, CAPTCHA, logging and
  route-exposure regression tests.

No change to registration, provider configuration, schema or dependencies.

## Test

From `backend/`, activate `.venv`, then run `python -m pytest -q`.
Expected: 164 tests pass (138 previous + 26 new). The isolated run uses SQLite
with foreign keys enabled and mocked CAPTCHA, not live PostgreSQL or Cloudflare.

## Integration contract for the next phases

`LoginRequest`: `username`, `password`, `captcha_token`. Username lookup is
case-insensitive; do not normalize passwords. The verifier requires Turnstile
widget action `login`; the existing registration actions remain `registration`
and `registration_resend`. The active provider remains configured via `.env`.

`verify_login_captcha` returns a boolean. `check_login_credentials` returns an
internal `CredentialCheck` (account ID, accepted boolean), never an HTTP payload.
`record_login_failure` adds a `LOGIN_FAILED` or `CAPTCHA_FAILED` event without
committing; the caller controls the transaction. A failed credential check must
have the same client-facing error for an unknown username, wrong password or
unverified account. The dummy hash reduces timing differences but does not prove
constant-time behavior across the full network/database path. Exact typed
usernames and user-agent strings in audit records are untrusted text; escape them
in any monitoring display. Do not expose internal IDs or failure distinctions.

Next: enforce account lockouts and alerts, IP blocking, mandatory login OTP,
then sessions. Publish the actual request and response schemas when the public
endpoint is wired. Ensure lockout and IP-block responses do not leak account
existence. No frontend changes are needed for this patch.

Outstanding prior checks: live missing-registration-CAPTCHA rejection and
instructor approval of the Turnstile substitution; neither is claimed complete.
