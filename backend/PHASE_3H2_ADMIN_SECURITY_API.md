# Phase 3H.2 — Administrator-only demonstration configuration API

Requires Phase 3H.1, including Alembic revision `20261126_04`. No new migration or dependency. Merge the patch into the backend folder, keep `.env` and `.venv`, and run `python -m pytest -q` (315 passing tests in the isolated SQLite test environment).

## API

- `GET /api/admin/security-demo`: read the stored policy snapshot (passive; does not renew idle expiry).
- `PUT /api/admin/security-demo`: replace the complete configuration, requiring `enabled` (strict boolean) and `demo_timers` with all nine integer timer fields, each 1–3600 seconds. Field names appear in OpenAPI. Use a live administrator session, `credentials: include`, and the session-bound CSRF token returned by `GET /api/auth/session-csrf`, together with its signature cookie.
- Both endpoints require a verified active session with the current DB role `admin`, `APP_ENV=development` and `ALLOW_SECURITY_DEMO_MODE=true`. The master permission defaults to false. Leave it off until Phase 3H.3 is ready; no live timer changes occur in this patch. The snapshot's `timers` field is the selected policy, not a claim that authentication currently uses it.
- The update uses a row lock, full replacement (last committed write wins), and commits its before/after audit event atomically. Events: `ADMIN_DEMO_MODE_ENABLED`, `ADMIN_DEMO_MODE_DISABLED`, `ADMIN_DEMO_TIMERS_UPDATED`. Unchanged requests do not create a configuration-change event. No passwords, OTPs, session tokens or SQL parameters are recorded by these endpoints.
- Both reads and writes use `Cache-Control: no-store`. Error responses avoid raw database exceptions. Existing session/OTP enforcement is unchanged.

## Remaining work

Connect timer snapshots to the actual security services in Phase 3H.3, including explicit semantics for outstanding deadlines and avoiding administrator lockout without an unapproved role exemption. Then test normal and demo policy, build the minimal admin settings frontend separate from read-only monitoring, and test live PostgreSQL authorization and concurrency. No admin account provisioning or frontend changes are included. A ten-second OTP lifetime can expire before email arrives, and an equal cooldown/lifetime can prevent resending before expiry. Short IP windows may prevent reaching the threshold; customize timers individually.

Resume live testing at 3G.5B — OTP expiration. Preserve earlier test evidence, and retain normal-mode requirements.
