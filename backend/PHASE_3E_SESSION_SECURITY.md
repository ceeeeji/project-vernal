# Phase 3E — Secure session management

Install the three files into the existing backend. No new dependencies, environment
variables or Alembic migration. Run `python -m pytest -q` (258 tests in the isolated
reconstructed backend). This is an internal service, not a public login API.

## Transaction contract

- `complete_login` calls the existing login OTP verifier, which rechecks IP and
  account restrictions and consumes only a valid login OTP. In the same caller-owned
  transaction it resets counters, rotates the session token and appends LOGIN_SUCCESS.
  Commit rejected OTP attempts so the retry count persists. Roll back on database
  exceptions. Do not set a cookie or return success until commit succeeds.
- Tokens are 256-bit random URL-safe strings; only a SHA-256 digest is stored.
  A prior cookie for the same account is revoked on successful login. Unrelated
  sessions are not revoked. Session token and internal identifiers must not be
  serialized in API responses or logs.
- `check_session` reads current DB role and checks revocation and idle expiry.
  Expiration is inclusive at the deadline. Default `touch=False`; use `touch=True`
  only for intentional user activity, not passive polling. Retain the transaction
  through protected writes and commit any intended activity updates.
- `revoke_session` is idempotent, appends LOGOUT on first revocation, and leaves
  the record available for audits. Future logout endpoint must validate bound CSRF,
  commit revocation before returning success and clear the cookies.
- Existing session checks do not consult IP bans. New logins and OTP verification
  retain the Phase 3C/3D restrictions for all roles, including admins.

## Integration (Phase 3F)

Use `vernal_session` as a host-only HttpOnly SameSite=Lax cookie, scoped to /api,
Secure outside development. Browser-session cookie (no fixed Max-Age); database
expiration is authoritative. Confirm Next.js same-origin proxy forwards Set-Cookie
and Cookie correctly without logging their values. All sensitive responses require
Cache-Control: no-store. Never store tokens in browser JavaScript storage.

Authenticated state-changing routes need distinct session-bound CSRF: use
`issue_session_csrf` after session validation and `session_csrf_is_valid` before
writes. This is signed using the existing OTP_HMAC_KEY with a separate domain label;
its cookie is `vernal_session_csrf_sig`. A pre-login CSRF token cannot authorize
an authenticated mutation. Regenerate bound CSRF after successful login. Recheck
server session for every protected route, return safe generic errors, and use
current role for authorization. Implement the one-minute idle warning and redirect
on timeout/logout in frontend; back button must not display protected data.
Admin monitoring auto-refresh every 60 seconds must not extend idle expiration.
Only intentional activity should update expiration, with CSRF validation on any
explicit activity endpoint. Browser events are not proof of human presence.

Lock order: IP -> account state -> user -> OTP/session. Session-only operations
lock user then session, never acquire account/IP locks afterward. Future password
reset must coordinate with this order and revoke sessions after password changes.
Use PostgreSQL READ COMMITTED and test real concurrent verification, logout and
expiry; SQLite tests cannot establish PostgreSQL row-lock behavior. Trusted proxy
IP verification remains pending. No absolute session lifetime or single-device
policy introduced; no public endpoints in this patch.
