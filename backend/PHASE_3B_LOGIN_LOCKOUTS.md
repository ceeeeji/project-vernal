# Vernal — Phase 3B: account lockouts and security alert email

This is an internal service patch on top of the November 26 backend and Phase 3A patch. It does not modify registration, expose a login route, create sessions, require new packages, or change the database schema.

## Install and test

Merge the `app/` and `tests/` directories into `backend/`. Keep your actual `.env`, `.venv`, Alembic migration files, and all existing source files. In an activated backend virtual environment run `python -m pytest -q`. Expected: 185 tests passed (164 original plus 21 new). A dependency deprecation warning may vary with your environment.

## Rules and decisions

- Account-specific state is stored in `account_security_states`. The internal threshold for the Forgot Password prompt is two failures. The 3rd, 6th, and 9th failures lock the account for 15, 30, and 60 seconds respectively, in accordance with the revised requirements. The countdown is computed from the stored expiry, not a browser timer. An attempt during an active lock does not increment or extend the lock.
- Additional failures after the ninth receive another 60-second lockout, with no repeated tier email. This is a design choice for behavior beyond the specified tiers, subject to instructor confirmation.
- A tier alert is generated once per tier in each failure streak. Unknown accounts do not have account-specific state and cannot receive alerts. Alerts are only directed to verified email addresses; unverified accounts still have lockout state.
- Counters are reset only after a full successful login (including OTP verification), not after a correct password. Missing account security rows fail closed instead of being silently recreated.
- PostgreSQL `SELECT ... FOR UPDATE` serializes updates to an account's state row, retained through the caller's transaction. Tests assert the PostgreSQL statement and exercise state transitions on SQLite with foreign keys enabled. No live PostgreSQL concurrency test has been performed in the development environment.
- Emails contain the failed count, Philippine date/time, IP and browser/device, and a trusted configured password-reset link, not passwords, codes or security answers. SMTP must use STARTTLS or SSL. The reset URL must come from deployment configuration, never the incoming Host header. The real forgot-password URL is not yet wired. The test-only URL is `http://localhost:3000/forgot-password`.

## Integration contract (not a public API)

1. The eventual login handler must check CSRF, CAPTCHA and IP-based limits, use a consistent lock order, resolve the account internally, and acquire `lock_and_check_account` before password verification or OTP completion. Check account existence without exposing it. Recheck the lock when completing OTP, and maintain a consistent lock acquisition order across login, recovery, and password changes. Do not create a session before OTP.
2. Call `record_login_failure` (Phase 3A) and `record_account_failure` for the appropriate actual failures in the same transaction. Do not count CAPTCHA failures as wrong passwords in the account streak. Recovery answers will share the same account counter later. A missing user has no account state; IP and uniform unauthenticated countdown/forgot-password handling are still pending. Do not serialize the account-specific status or pending alert to the client.
3. Commit the failure/lockout transaction before calling `deliver_committed_alert` once for each returned pending alert. Never send a pending alert after rollback. SMTP happens after the account lock is released and a separate transaction records `ALERT_EMAIL_SENT` or `ALERT_EMAIL_FAILED`. The endpoint must not leak whether an alert was sent through status, body or observable response timing. Plan dispatch accordingly and handle internal errors with sanitized logging.
4. Following a fully verified and consumed login OTP, call `reset_after_completed_login` inside the same transaction as session issuance; active locks are rejected. Caller must have verified OTP; this helper is not a standalone authorization check.

Alert delivery is not crash-safe exactly once: there is no durable outbox or automatic retry yet. A process crash after committing a tier may lose its email, or a crash after SMTP could leave the delivery log missing. This is a known limitation for the later orchestration phase. Do not blindly retry a pending alert. No real SMTP message was sent during automated tests.

## Still pending

IP blocking; uniform public-facing login errors and countdown behavior (including unknown accounts); live PostgreSQL concurrent request verification; login OTP; session issuance/logout/idle timeout; wiring the alert destination URL and testing real alert delivery; frontend integration. The login endpoint stays intentionally unavailable until these controls are integrated.
