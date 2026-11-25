# Vernal — Phase 3C: persistent IP blocking

This patch builds on the November 26 backend, Phase 3A and Phase 3B. It adds internal IP policy functions; no login route, session or UI is enabled yet. No database migration or dependency change is needed: it uses the existing `activity_logs` and `ip_blocks` tables.

## Install and test

Stop FastAPI. Merge these files into the existing `backend/` folder:

- `app/login_ip_block.py` (new)
- `app/login_security.py` (replace; backward-compatible optional timestamp on the existing failure logger)
- `tests/test_login_ip_block.py` (new)
- `PHASE_3C_IP_BLOCKING.md` (new)

Keep `.env`, `.venv`, migrations, registration, and the existing lockout service. From the activated virtual environment in `backend/`, run `python -m pytest -q`. Expected: 212 tests (185 previous + 27 new). A dependency deprecation warning may vary by installation.

## Policy

- Count genuine rejected login credential checks from the same canonical IP across all usernames, including unknown accounts, in the rolling interval `(now - 600 seconds, now]`.
- The tenth such failure creates an `ip_blocks` record with a ten-minute expiry and appends an `IP_BLOCKED` event in the same transaction as the `LOGIN_FAILED` event. The stored window start is the beginning of that rolling interval, not necessarily the first actual failed attempt.
- An active IP block rejects further login attempts regardless of username. Requests denied by an active block do not increase the counter or extend the block. At the exact expiry boundary, the block is no longer active. Historical block records remain for monitoring. Successful logins do not erase prior IP failures from the rolling window.
- CAPTCHA/CSRF rejections, OTP failures and requests stopped before credential verification by account/IP locks are not counted as wrong-credential events. These have separate security controls/logging. This interpretation is based on the handout's definition of `LOGIN_FAILED` as wrong username or password.
- Normalize IPv4/IPv6, including IPv4-mapped IPv6. Reject missing/invalid client addresses rather than skip policy checks. No arbitrary subnet aggregation or proxy-header trust is introduced.
- Store the typed username and required activity metadata as untrusted data. Never store submitted passwords, OTPs, CAPTCHA tokens, or raw SQL/exception values. Render log fields as escaped text. The existing PostgreSQL and SQLAlchemy parameter-hiding settings remain unchanged.

## Integration contract (not an HTTP route)

1. The endpoint must validate CSRF and determine a trustworthy client IP. Do not read an arbitrary incoming `X-Forwarded-For` value. Resolve the deployment's real-client-IP trust boundary before enabling public login: the existing Next.js same-origin proxy may make all callers appear as loopback unless the trusted proxy forwards the address and Uvicorn accepts it only from explicitly trusted peers. Direct API access and spoofed headers need integration tests. Shared NAT addresses can legitimately share a block. Exact-IP blocking alone is not protection against distributed attacks or rapid IPv6 rotation.
2. Use a single transaction and acquire the IP lock via `lock_and_check_ip(db, client_ip)` **before** any account lock or credential verification (and before other writes). CAPTCHA can be verified before the transaction to avoid holding locks during external network calls; blocked clients must still be denied before authentication. If blocked, return a generic IP-wide response with appropriate retry time, not account-specific state. Keep a consistent IP-then-account lock order across login, OTP and future recovery operations.
3. After a genuine rejected credential check, invoke `record_ip_login_failure` with the internal `CredentialCheck` and the same IP; this writes the `LOGIN_FAILED` activity event itself. **Do not also call `record_login_failure` for that attempt**, or it will be counted twice. Call the existing Phase 3B account-failure service for relevant known accounts, within the same transaction. Commit before sending any pending alert. The separate CAPTCHA failure logger remains available. Never reset an IP counter upon account success.
4. The IP service uses a deterministic, namespaced PostgreSQL `pg_advisory_xact_lock` bigint key to serialize transactions per address, including addresses with no existing block row. It requires the normal `READ COMMITTED` isolation level with autocommit disabled, so the next statement after lock acquisition can see committed failures. All writers of login failure events must follow this locking protocol. The lock stays held until transaction commit/rollback. For runtime timestamps omit `now` so the clock is sampled after acquiring the lock; explicit timestamps are for deterministic tests. Do not perform SMTP while holding the lock.
5. Recheck IP and account restrictions during login OTP verification and before session issuance. No public login is enabled by this patch. Future endpoints must handle errors with generic responses, roll back on DB failures, and not expose account-specific lockout state or raw database exceptions.

## Verification scope

27 new tests check the threshold across usernames, IP isolation, persistence across transactions, expiry and reblocking, exact rolling-window boundaries, event filtering, rollback, address normalization, sensitive data handling, and PostgreSQL advisory-lock statement/transaction guards. SQLite tests are sequential and use a disposable test database. They do not establish real PostgreSQL concurrency behavior. The production advisory-lock behavior, actual reverse proxy address handling, uniform HTTP responses, and end-to-end login enforcement remain to be tested in Phase 3F.
