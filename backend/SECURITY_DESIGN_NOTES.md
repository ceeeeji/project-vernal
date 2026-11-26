# Design decisions and threat-model starter — verify against actual implementation

These are technical notes, not a finished submission or fabricated development journal. Explain in your own words and append actual evidence. Instructor's revised limits supersede original seed numbers; unresolved approvals remain in the installation guide.

| Threat | Defence / reason | CIA |
|---|---|---|
| SQL injection | SQLAlchemy bound expressions for user input; constant migration DDL. | I/C |
| XSS, including stored attacker usernames | JSON API and React text escaping; no raw HTML. UI verification still required. | C/I |
| CSRF | HMAC-signed prelogin double-submit token, separate session-bound token for authenticated writes, HttpOnly signature cookie. | I |
| Username enumeration | Generic login/answer errors, dummy Argon2id, deterministic fake question sets for nonexistent accounts. Question knowledge can still distinguish accounts; documented limitation. | C |
| IP brute force | PostgreSQL transaction advisory lock and rolling failure window shared across accounts and reset answers; normal 10 failures/10 minutes, 10-minute ban. | C/A |
| Session theft/replay | 256-bit opaque token stored only as SHA-256 digest, HttpOnly SameSite cookie, Secure outside development, server idle expiry, revoke on logout/reset. | C |
| Password reuse | Argon2id (19 MiB, two iterations, one lane); retain current and preceding two hashes; exact comparison without normalization. | C |
| Registration bots | Honeypot and validated provider challenge with expected hostname/action. | A |
| Log tampering | Insert-only code, database statement-level trigger, read-only admin API, access audit; owner/superuser can bypass. Separate restricted runtime role recommended. | I |
| Error disclosure | Sanitized diagnostics outside web root, generic client error, no submitted values or raw SQL logged. | C |
| Secrets exposure | Backend .env, independent OTP HMAC/encryption keys, .gitignore; manually audit Git history and rotate compromised secrets. | C |
| Clickjacking and MIME sniffing | DENY and nosniff headers; frontend must configure same headers. | C/I |
| Database dump disclosure | AES-256-GCM with random 12-byte nonce, authenticated ciphertext bound to owner UUID; key independent from OTP HMAC; not zero-knowledge. | C |

## Recovery design
RecoveryRequest ID is random, valid 5 minutes, consumed on answer check. The user sees three registered questions, or stable decoys. Wrong answer consumes ticket and shares the login account/IP policy. Correct answer can only issue purpose-bound OTP, never a session. Verification atomically consumes the OTP and creates a short-lived opaque reset grant; only its digest is in PostgreSQL, browser stores HttpOnly cookie. Change Password checks that grant and password policy/history in a transaction, changes password, consumes all grants, cancels outstanding OTPs, revokes sessions, and resets lockout counters. The change email is dispatched after commit. Answers are case-insensitive via lowercasing before hashing; raw passwords are not normalized. OTP uses HMAC with separate secret because six-digit codes have low entropy. Hashes are one-way; encryption is reversible with the key because user must read own note.

## Monitoring
CLI scans last 24 hours. IP pattern uses normal threshold of ten failures; account pattern counts distinct IPs; OTP pattern is sliding ten-minute window; off-hours is 00:00–05:00 Manila (end exclusive). Deduplication uses unique `(pattern,target,flag_date)` and PostgreSQL ON CONFLICT DO NOTHING. Dashboard reads database events and flags; passive refresh does not extend session. Keep typed usernames as untrusted text, escape when rendering. Activity logs contain IP, UA, typed username; treat as personal information. Set an approved retention and access policy before real deployment.

## Remaining academic deliverables
Your actual approved proposal and revised seed/limit table, privacy notice, error-message mapping, README, threat model, design decisions, self-test evidence, Git history and honest development journal. Demonstrate actual emails and script and explain the code without AI; the instructor may ask you to implement an extra requirement live. Do not fabricate evidence or claim instructor acceptance.
