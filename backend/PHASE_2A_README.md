# Phase 2A — Server-side registration validation and password hashing

This patch adds *core validation and hashing utilities* but intentionally **does not expose a registration endpoint**. Registration isn't safe to accept until CAPTCHA, honeypot, OTP delivery, account-abuse checks, and the approved four system-specific fields are integrated.

## Install

1. Merge the patch's `backend/` contents into the existing `vernal/backend/` folder, keeping your real `.env` unchanged.
2. In your existing activated `.venv`, run:
   ```bat
   python -m pip install -r requirements.txt
   python -m pytest -q
   ```
3. These tests do not need a live PostgreSQL server; existing Phase 1C tables are unchanged.

## What the code handles

- Registration's core fields (ID number, name components, adult birthdate, six address fields, email, username, password, confirmation, consent, three distinct authentication questions).
- Revised instructor values: usernames 6–20, password 8–64, name max 50. No student-number seed formulas.
- Question bank Q1–Q8; exactly three different selections with validated answers.
- Password strength policy: Weak / Medium / Strong; reject Weak. This is a **project design decision** that can be refined and explained in `DESIGN_DECISIONS.md`.
- Argon2id password hashes with unique salts. Answers are lowercased and Argon2id-hashed as required; never store or log raw answers.

## Explicitly NOT complete yet

- No registration API, user creation, email sending, or OTP verification.
- No frontend validation, CAPTCHA, honeypot, or username availability endpoint.
- No uniqueness queries, rate limiting, audit events, or privacy notice page.
- No four extra vernal-specific fields or AES-256 encrypted sensitive field.
- No session or lockout security yet.

## Why this is safe as a separate step

The schema created in Phase 1C remains unchanged; this code can be unit tested without adding an insecure registration flow. The API will be added in Phase 2B/2C once the missing controls are ready.

## Password design decision

The current sample strength policy requires length 8–64 and either (a) at least 3 character classes, or (b) at least 12 chars with at least 2 classes. Length 12+ with 3 classes is classified Strong. This is an academic strength meter policy rather than a complete measure of password entropy; common compromised passwords should also be blocked before production use.

Argon2id parameters currently follow the 19 MiB / 2 iterations / 1 lane option, chosen for reproducible local development. Benchmark and tune for your target hardware before deployment.

## Privacy warning

The handout requires more personal fields than a password manager normally should collect. Only collect what's actually required for the academic project, document why, and do not persist unnecessary personal data beyond the requirements.
