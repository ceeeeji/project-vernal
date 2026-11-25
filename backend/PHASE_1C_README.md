# Phase 1C — Security database tables (PostgreSQL)

This patch **adds** `backend/app/models.py`, `backend/alembic.ini`, the `backend/alembic/` folder and `backend/tests/test_security_schema.py`. Merge into your existing `vernal/backend/` folder. **Do not delete or replace your working `app/main.py`, `app/database.py`, `.env`, or frontend.**

## What's included

Ten tables: `users`, `authentication_answers`, `otp_challenges`, `account_security_states`, `ip_blocks`, `security_sessions`, `password_history`, `password_reset_grants`, `activity_logs`, `security_flags`.

- Uses `xxxx-xxxx` **ID Number as the user primary key**, per the handout.
- Uses the final announcement's relevant field lengths: username up to 20, name fields up to 50. Input constraints including minimum username length 6, age >=18, password strength, all address rules, and exactly 3 different chosen questions MUST be checked in later registration APIs. The schema alone cannot validate them.
- The instructor requires **four system-specific registration fields of three distinct kinds**. Those are deliberately **not invented** in this patch. We will add them from your approved proposal before building registration.
- Passwords/security answers/OTP codes have **hash/digest storage columns only**, not plain-text columns.
- Account state tracks progressive lockouts. `activity_logs` can be queried for the required 10-minute sliding IP-failure window; no separate login_attempts table is necessary.
- `security_sessions` stores a *digest*, never a bearer session secret. Fifteen-minute idle timeout is implemented in subsequent session logic, not in this schema.
- `password_reset_grants` supports one-time, expiring reset authorization.
- `activity_logs` has DB triggers rejecting UPDATE, DELETE, and TRUNCATE; it also records `LOGIN_FAILED`, `OTP_SENT`, etc. when the later services are added.
- `security_flags` has unique `(pattern, target, flag_date)` for daily deduplication. Compute `flag_date` in **Asia/Manila**, not UTC.

## Step 1 — Test locally (VS Code, Command Prompt in `vernal/backend`)

```bat
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m pytest -q
```

If Phase 1B connectivity was verified, leave your existing `.env` alone.

## Step 2 — Create tables (ONE-TIME migration; use only against `vernal_db`)

```bat
python -m alembic upgrade head
python -m alembic current
```

Expected migration: `20261117_01` and then a current revision with `(head)`.

**Run `upgrade head` only once**. Subsequent reruns will be no-ops after the revision is applied. Never run `downgrade base`: that would erase your security data.

## Step 3 — Verify the tables in pgAdmin

Expand `vernal_db > Schemas > public > Tables` and refresh **Tables**. You should see the ten security tables plus `alembic_version` (11 total).

You may also run this read-only SQL in the `vernal_db` Query Tool:

```sql
SELECT table_name
FROM information_schema.tables
WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
ORDER BY table_name;
```

## Security status after this patch

Schema and logging structure **prepared** only. Registration, OTP, lockout behavior, sessions, access control, encryption-at-rest, monitoring and all thirteen defenses still need implementation and attack tests.

**Important:** The current local development role `vernal_app` owns the database and could technically remove logging triggers. The migration blocks normal update/delete operations, but strict database append-only enforcement should later use a separate migration owner and restricted runtime database role. Do not claim complete tamper resistance yet.

## If you get an error

Stop and send only the error text with all credentials and connection strings hidden. Do not recreate the database, delete tables, or run `alembic downgrade` without reviewing the issue.
