# Vernal — signed-in account password change

This is a cumulative vault UI + password-change update built against the supplied frontend and backend archives. It replaces only the files in the ZIP; it does not replace entire directories, reset the database, or require new package dependencies. Both user and administrator accounts use the same Account dialog.

## Before installing

- Save your current work in Git and make a database backup. Never include credentials, `.env` files, or database exports in a shared ZIP.
- Stop Next.js and Uvicorn with Ctrl+C. Copy the ZIP contents into the existing `vernal` project root, merging directories and replacing matching files. Do not delete the existing `backend/alembic/versions` directory.
- This migration is based on the confirmed `20261126_05` head; it recognizes both the legacy double-prefixed OTP purpose constraint and the canonical name. It deliberately stops if neither or both are present.

## Backend (VS Code PowerShell, from the project root)

```powershell
cd backend
.\.venv\Scripts\python.exe -m alembic current
```

Confirm `20261126_05` before upgrading. Do not stamp the database, downgrade, or run manual DROP commands if the current revision differs.

```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m app.check_registration_schema
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --no-proxy-headers
```

Expected new revision: `20261126_06 (head)` and zero detected schema differences. Existing passwords and private notes remain unchanged by the migration. It adds a nullable session-binding column and extends the OTP purpose constraint; no existing data is deleted. Downgrade intentionally refuses to erase any password-change challenges; use a pre-upgrade backup for rollback after such challenges exist.

## Frontend (separate VS Code PowerShell terminal at project root)

```powershell
npx tsc --noEmit
npm run lint
npm run dev
```

No additional npm or Python dependencies are needed. If a local build or migration fails, stop and inspect the error rather than bypassing checks.

## Live test (use a disposable test account)

1. Log in normally and open Vault → Account → Change password. Both account roles use this form.
2. Enter the current password and a different medium/strong new password twice. Select Send verification code.
3. The registered email receives a six-digit password-change OTP. The account password is unchanged at this point. Verify using the emailed code. Wrong codes count; a third failed attempt invalidates that challenge. Resend uses existing server timestamps, limits, and session binding, and replaces the old code.
4. On success, all account sessions are revoked, a password-changed email is scheduled through the existing notification service, the login challenge stored by the browser is cleared, and the login screen displays a success notice. Sign in using the new password. Existing unified OTP cooldown and rolling cap still apply; wait for the server-indicated cooldown if needed. Do not remove them for testing.
5. Confirm the old password fails, that the new password works, that another tab/device cannot use the old session, and that the existing forgot-password recovery still works independently. Avoid running repeated negative attempts on your main account because they count toward lockout/IP limits.

## API integration

All three routes use the existing HttpOnly session cookie and session-bound CSRF header, obtained via `GET /api/auth/session-csrf`. All are POST:

- `/api/auth/password-change/start`: `{current_password}`; returns challenge_id, expires_at, next_resend_at and message.
- `/api/auth/password-change/resend`: `{challenge_id}`; requires the same active session and nonexpired challenge; returns replacement metadata.
- `/api/auth/password-change/complete`: `{challenge_id, otp, password, password_confirmation}`; verifies purpose, owner, session, expiry and attempt limits, then applies the change atomically with Argon2id hashing, password history, revocation of sessions and pending recovery/OTP artifacts, and activity logging. Successful verification consumes the code even if password history rejects the proposed password; restart with current-password verification to try again.

The existing recovery-based Change Password endpoint is untouched and still requires its single-use OTP reset grant. The new purpose uses the existing dynamic OTP timers and global resend restrictions. Incorrect current-password attempts share existing account/IP lockouts; `LOGIN_FAILED` audit entries identify `flow=password_change` so existing counters remain intact. Raw passwords and OTPs are not stored in local/session storage, audit details, or database columns. The browser retains the proposed new password only in component memory while waiting for OTP. A canceled dialog clears that memory; its already-issued code cannot be used outside the original session and expires normally.

The existing browser strength meter is retained (it requests a symbol); the backend reuses the same strength and history rules as existing password recovery. The new change flow requires both current password and OTP, not the recovery security question. No extra CAPTCHA is introduced for the authenticated change flow.

## Verification scope

The backend suite runs against the supplied tests using disposable SQLite and simulated mail/CAPTCHA. The live PostgreSQL migration, full Next.js typecheck/build/lint and real browser/SMTP tests must still be run locally. The original migration directory and database were not included in the archive; the new migration was constructed against the confirmed prior revision and verified constraint names.

The vault's sample login records remain demo state, not persistent password records. This patch changes account credentials, not the saved login passwords. The administrator monitoring and configuration pages retain their existing layouts.
