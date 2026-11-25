# Vernal security implementation tracker

Only count protections as **verified** after full integration and negative tests.

| # | Handout protection | Status as of Phase 2C | Evidence / remaining work |
|---|---|---|---|
| 1 | SQL injection | Foundation only | SQLAlchemy models/migrations use parameterized queries; verify all public inputs later |
| 2 | XSS | Not verified | Frontend escaping and admin log rendering need testing |
| 3 | CSRF | Not implemented | Add server-checked tokens to state-changing session requests |
| 4 | Username enumeration | Not implemented | Consistent responses during login and recovery |
| 5 | IP blocking | Schema only | Implement 10 failures in 10 min, block 10 min, test across accounts |
| 6 | Session hardening | Schema only | Secure cookies, rotation, timeout, revocation, logout |
| 7 | Password history | Schema only | Block reuse of last 3 |
| 8 | Honeypot | Unit-tested helper | `app/anti_bot.py`; integrate on registration |
| 9 | Activity log | Schema + OTP helper | `OTP_SENT`, `OTP_FAILED`, `ACCOUNT_VERIFIED` on OTP service; test real DB, add all events/IP/user-agent |
| 10 | Error handling | Partial | Avoid secret/OTP leaks; implement full API exception handling |
| 11 | Secrets management | Partial | Settings read `.env`; verify `.gitignore` and Git history; never commit SMTP/HMAC secrets |
| 12 | Security headers | Partial | Middleware sets X-Frame-Options DENY and X-Content-Type-Options nosniff; verify every response |
| 13 | AES-256 encryption at rest | Not implemented | Choose a justified sensitive system field; no vault dependency |

## Phase 2C — OTP security (functionality requirement, not a separate numbered protection)

`app/otp_security.py` implements keyed digest storage and single-use verification, 5-minute expiration, three-strike invalidation, 60-second global cooldown, and max 3 resends per 15 minutes. `app/otp_mailer.py` uses encrypted SMTP. Unit tests pass; API/frontend/real database/mail delivery are not integrated yet.

For the instructor's live demo, retain practical evidence of wrong/expired OTP failures and ensure no plaintext code appears in PostgreSQL or activity logs. Also explain why a keyed digest is used for a 6-digit OTP rather than a normal fast unkeyed hash.
