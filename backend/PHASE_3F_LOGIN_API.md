# vernal — Phase 3F: login API integration (backend)

Prerequisites: Phase 3A–3E patches installed; 258 tests previously passing. This patch exposes the previously internal services. It requires no migration or new dependency. It does not implement password recovery, the admin dashboard, or a vault.

## Installation and verification

Stop FastAPI; merge the ZIP into backend/ (do not overwrite .env or .venv). Run `python -m pytest -q` from the activated virtual environment. Expected 271 passing tests (258 existing, including two updated route-availability assertions, plus 13 new HTTP tests). For same-laptop development start with:

```bat
python -m uvicorn app.main:app --reload --no-proxy-headers
```

This deliberately ignores forwarded headers at the transport layer. The Next.js same-origin proxy and all local browser clients will be seen as loopback if they connect through the local proxy. This is acceptable for the shared-IP demo, NOT for deployment with many clients. Before deployment, configure a trusted proxy that strips client-provided forwarding headers and sets the actual address, restrict direct backend access, and configure Uvicorn's trusted peer list. Test with independent source addresses and spoofed headers. Do not use `--forwarded-allow-ips '*'`. PostgreSQL advisory lock/concurrent request tests are still required; SQLite cannot establish these guarantees.

The password reset alert URL defaults to `http://localhost:3000/forgot-password`. Set `PASSWORD_RESET_URL` in backend/.env only if the frontend uses another address or path. For production use the actual trusted HTTPS URL. Do not derive it from request headers. Password recovery itself is not yet implemented.

## HTTP contract

All paths below begin `/api/auth`. Fetch through the same-origin Next.js proxy; forward request cookies and all Set-Cookie response headers (including multiple headers); do not store credentials, OTPs or session tokens in localStorage. Fetch with `credentials: 'include'`, `cache: 'no-store'`. Never cache authentication requests or responses. Obtain the latest OpenAPI JSON from the running backend at `/openapi.json`.

| Method/path | Request | Success |
|---|---|---|
| GET /csrf | none | 200 `csrf_token` and pre-auth signature cookie |
| POST /login | username, password, captcha_token (Turnstile action `login`) | 200 message, challenge_id, expires_at, next_resend_at; no new session |
| POST /resend-login-otp | challenge_id, fresh captcha_token (action `login_resend`) | 200 message, replacement challenge_id, expires_at, next_resend_at, resends_remaining_in_window |
| POST /verify-login | challenge_id, otp (string) | 200 message, username, role, idle_expires_at; HttpOnly session cookie |
| GET /me | session cookie | 200 username, role, idle_expires_at; passive, no activity refresh |
| GET /session-csrf | valid session cookie | 200 csrf_token and session-bound signature cookie; passive |
| POST /session/activity | session cookie, session CSRF | 200 username, role, refreshed idle_expires_at |
| POST /logout | session cookie, session CSRF | 200 message, clears session cookies; revokes server session |

Pre-auth POSTs use the `X-CSRF-Token` header with the token from `/csrf` and its matching cookie. Session POSTs use the `X-CSRF-Token` header from `/session-csrf` and its own matching cookie, not the pre-auth token. Both sets of cookies must pass through the proxy. Serialize CSRF acquisition across requests when issuing a new signature cookie; a new signature invalidates the previous token for that browser. Handle 403 by refreshing the correct CSRF token, not by bypassing protection. Retried login/resend submissions require fresh CAPTCHA tokens. Server-side session expiry is authoritative; dashboard navigation must verify `/me` and redirect on 401, including browser reload. Role is server-derived; never authorize from client state. Do not call `/session/activity` on passive polling or timers; use deliberate activity (throttled events), warn near idle deadline, and clear UI when expired. Logout is a CSRF-protected POST, not a GET.

HTTP errors: 400 invalid CAPTCHA/OTP; 401 generic wrong/unknown/unverified/locked credentials or expired session; 403 CSRF; 429 IP block or OTP send limit (honor Retry-After when present); 422 safe validation; 503 service unavailable. Only a successful OTP verification creates a new session. Any pre-existing session remains subject to normal expiry/revocation. Show forgot-password link after two generic 401 login responses using client UI state; this is presentation only, not a security counter. Account lockout durations are enforced in PostgreSQL, not sent to unauthenticated clients, to avoid revealing account existence. Display generic login failure; do not fabricate an account-specific timer. The IP block timer is IP-wide and may be displayed. Instructor review of this presentation choice may be needed if they require a visible account-specific timer.

## Implementation decisions and limits

* Login, resend and OTP verification check IP bans and account locks; valid existing sessions are not revoked solely because of a ban, for users and admins alike.
* Login counts genuine wrong-credential checks across all usernames, including during an existing account lockout. Locked accounts do not extend their lock or increment their account counter; this change keeps the IP counter from revealing account existence via a different threshold. Correct credentials during a lockout are still denied but are not wrong-credential failures. CSRF/CAPTCHA/OTP failures are separate events. Generic HTTP responses and dummy hash verification reduce enumeration risk, not guarantee constant-time behavior; registration duplicate enumeration remains a separate outstanding review.
* Lockout alert dispatch happens after the committed transaction via an in-process response background task. SMTP/audit errors are not exposed to the browser. Delivery is best-effort, not a durable outbox; live SMTP tests and a final decision on retries remain pending. OTP SMTP sends occur under the transaction locks as in the existing service; this preserves atomic issuance but can delay other login transactions during slow delivery. A message sent just before a commit failure may be unusable.
* The shared account OTP send window still applies across purposes; a newly verified registrant may need to wait before signing in. Resending supersedes the previous challenge; use the latest ID and a fresh CAPTCHA. Expired/exhausted challenges require credentials again. Challenge IDs remain opaque; no additional device binding introduced.
* Username input containing NUL or unpaired surrogate characters is rejected before database access. No submitted passwords, OTPs, CAPTCHA tokens, raw SQL or DB exceptions are added to the new login logs. Existing database logging safeguards remain in place; typed usernames and user agents are untrusted audit fields and must be escaped on rendering.
* 13 new HTTP tests exercise the full happy path, no-session-before-OTP, replay rejection, persistent OTP failures, missing/invalid CAPTCHA, generic responses, lockout alerts, IP threshold and raw header spoofing at ASGI level, resend, authenticated CSRF, passive session checks, explicit activity, logout, expiry, admin parity, rollback on SMTP failure and documented response models. Two earlier tests that intentionally required the absence of login routes now require CSRF on the exposed routes. Tests are sequential SQLite with mocked SMTP and CAPTCHA. They do not prove live PostgreSQL, provider, proxy, email or browser behavior. Production HTTPS cookie behavior and real concurrency remain to be verified. No absolute session lifetime or device-binding policy was added.
* Manual IP unblocking remains an optional Phase 5 feature subject to instructor approval, separate from the read-only dashboard, with append-only audit event ADMIN_IP_UNBLOCKED and an explicit historical failure window policy. No changes for that feature are included here.
