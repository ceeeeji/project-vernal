# Phase 3H.1 — Database-backed demo policy foundation

This is an additive foundation, not an active demo mode. Existing authentication services continue to use their original durations. No admin routes or UI are introduced yet.

## Install
Stop the backend, back up vernal_db using pgAdmin (Custom format), merge these files into backend, preserving .env. Activate the virtual environment and run `python -m pytest -q` (294 tests passed in the isolated Python 3.13/SQLite environment). Check `python -m alembic current` is `20261118_03`, then run `python -m alembic upgrade head` and `python -m alembic current` (expected `20261126_04 (head)`). Do not reset the database. Run `python -m app.check_registration_schema`; expect zero differences and matching revision. The actual PostgreSQL migration has not been run in the isolated environment; upgrade and downgrade SQL were rendered offline.

## Policy
The singleton `security_demo_config` row (id=1) is created disabled with all nine editable timer fields set to 10 seconds. The normal policy stays fixed: OTP expiry 300, resend cooldown 60, resend window 900, lockouts 15/30/60, IP window 600, IP ban 600, session idle 900 seconds. Each demo timer is a strict integer 1–3600; DB CHECK constraints enforce bounds and singleton id. No attempt thresholds are configurable.

`ALLOW_SECURITY_DEMO_MODE=false` is the default master permission; only the development environment may use the stored demo policy. Leave the permission disabled for now. `read_security_policy()` reads a fresh immutable snapshot without modifying the database; it does not read the demo table when permission is unavailable. No application request uses it yet. Do not manually enable the row; admin authorization, session CSRF, transactional auditing, and the timer service integration are pending. No production mode may activate demo policy.

## Follow-up decisions
Next: protected admin API, then integrate timer snapshots into existing security services and test all paths. Existing absolute OTP, IP ban and lockout expiry timestamps must not be revived or silently rewritten. Session transition behavior, warning lead time, rolling window behavior, and admin lockout recovery require explicit treatment before activating the controls. No admin timeout exemption has been approved. All-10-second settings may make OTP delivery/resending and accumulating IP failures impractical; adjustable values let the presenter choose suitable durations.

Test-only SQLite CHECK compiler hook now preserves CHECKs for the new settings table; pre-existing PostgreSQL-specific checks remain simulated as before. Live PostgreSQL concurrency and trusted proxy tests still pending.

Resume live testing at 3G.5B (OTP expiration) after Phase 3H integration, regression testing and frontend settings integration. Instructor approval of Turnstile and demo mode should be obtained; demonstrate normal policy separately.
