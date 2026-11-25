# Vernal IT 107 — 13 Protection Tracking (2026-11-18)

This document distinguishes **unit-tested infrastructure** from full live
security verification. No protection is yet certified complete end-to-end.

| # | Protection | Current evidence / remaining work |
|---|---|---|
| 1 | SQL Injection | SQLAlchemy ORM queries parameterized; full injection tests pending |
| 2 | XSS | React display behavior and log rendering unverified |
| 3 | CSRF | Signed double-submit token for registration POSTs; unit-tested; live browser test pending |
| 4 | Username enumeration | Registration duplicate messaging per handout; login/recovery generic-error implementation pending |
| 5 | IP blocking | Database table exists; 10 failures/10 min enforcement pending |
| 6 | Session hardening | Database structure exists; session authorization, idle timeout and logout pending |
| 7 | Password history | Initial hash retained; last-three reuse prevention pending |
| 8 | Honeypot | Registration honeypot unit-tested; live bypass test pending |
| 9 | Activity logging | Registration/OTP/CSRF/CAPTCHA events unit-tested; remaining events pending |
| 10 | Error handling | Request validation suppresses submitted secret data; general error-handling review pending |
| 11 | Secrets management | `.env` convention established; verify Git history and ignore rules |
| 12 | Security headers | Middleware adds DENY/nosniff; inspect actual responses and add hardening as necessary |
| 13 | AES-256 at rest | Not yet implemented; select appropriate sensitive system field per approved design |

**Academic caveat:** the reduced registration form remains conditional on
the instructor's acceptance. Do not claim approval or full compliance yet.
