# vernal frontend update

## Install on Windows

This is a source overlay for the existing vernal project. The project root is the directory that contains the frontend `package.json` and `src`. The baseline used here was the supplied November 26 frontend with the login/session and administrator configuration updates applied. The final v5 source archive supplied the backend and handoff guide. Local edits made after those frontend snapshots are outside this comparison.

1. Save `vernal-final-frontend.zip` in Downloads. Stop the running Next.js frontend with Ctrl+C in its terminal. Your installed FastAPI backend can keep running on port 8000.
2. In Windows Command Prompt, run the following. The first tar command saves the current source before applying the overlay.

```bat
cd /d "%USERPROFILE%\Documents\0vernal\vernal"
tar -cf "%TEMP%\vernal-src-before-final.tar" src
tar -xf "%USERPROFILE%\Downloads\vernal-final-frontend.zip"
npm run dev
```

3. Open `http://localhost:3000` or the local address printed by Next.js. For production mode use `npm run build` followed by `npm start` in the project folder. Use `npm ci` first if dependencies have not been installed.

The ZIP contains updated source, this guide, and an optional regression suite. It omits your existing Next.js configuration, dependency manifests, environment files, and backend.

## Dependencies and environment

The application uses the existing package lock and needs no new npm dependency or frontend environment variable. Keep `NEXT_PUBLIC_TURNSTILE_SITE_KEY` set for your frontend hostname when building. The server-side proxy uses `VERNAL_API_ORIGIN` if set and otherwise connects to `http://127.0.0.1:8000`. Keep the configured vault encryption key, SMTP credentials, OTP key, and Turnstile secret on the backend. An existing vault encryption key must be retained to read previously saved notes.

## Where to find the changes

- **Forgot password** appears after two unsuccessful credential checks on the login form. Recovery asks for a username, a fresh Turnstile check, one of the returned security questions and answer confirmation, then a six-digit email code. Resending uses a fresh Turnstile check. The interface uses the server's deadlines and switches to the replacement challenge after a successful resend. Verification authorizes a password change through the HttpOnly reset cookie. Password and answer fields stay in memory. Reloading before OTP verification restarts recovery. Reloading the new-password form rechecks the grant.
- **Vault → Account → Change password** opens the same identity-verification flow. The API accepts a new password and confirmation with a recovery grant. It does not define a signed-in change endpoint that checks the current password. A successful change revokes previous sessions and returns the user to login.
- **Vault → Private note** opens the current account's note. Save creates or updates up to 1,000 characters. Clear saved note asks for confirmation and saves empty contents. The backend exposes GET and PUT only. It retains an encrypted row after clearing.
- **Vault → Account → Security monitoring** is available to administrators. The dashboard displays the seven daily metrics, 24 hourly buckets, top five IPs, security flags and the latest 50 matching activity events. Dates use Manila time. The filters apply to the log table. The backend supplies counts of current lockouts and blocks plus the block status for each top IP. Separate rosters are outside the published API. Automatic refresh makes a passive GET every 60 seconds while the page is open. Intentional input still uses the existing throttled activity mechanism.
- **Security Configuration** remains a separate administrator route. The backend's monitoring command produces flags. Opening the monitoring page reads the resulting records.
- **Registration** keeps its three steps. The optional name extension field now reads “Not collected” because the final registration schema forbids extra properties. The existing symbol requirement in the registration UI also applies to new passwords in recovery. The supplied server strength validator allows certain passwords without symbols, so server-side symbol enforcement would require a backend policy change.

## Verification

The package has no existing npm test script. ESLint, TypeScript with no emit, and the production Next.js build passed. The uploaded backend suite ran **346 passing tests**, with one Starlette TestClient deprecation warning. The browser suite uses the compiled Next.js server, its real API proxy, and the supplied FastAPI handlers against the backend's disposable SQLite fixtures. Turnstile and email delivery are test adapters in this suite. The installed PostgreSQL service, real email, deployed client IPs, and live Cloudflare checks require the planned live run.

All **six browser tests passed**. The included browser coverage exercises registration activation, the two-failure recovery link, answer confirmation, OTP cooldown and challenge rotation, a code beginning with zero, password-history rejection, recovery grant consumption, note persistence and clearing, cookie and CSRF enforcement, admin access denial, monitoring filters and passive refresh, rate-limit feedback, and a 10-second demo idle timeout. The monitoring test compares the backend idle deadline before and after an automatic refresh.

For an optional rerun, use the backend virtual environment with its test dependencies. Install Python Playwright and Chromium into that test environment. The test starts separate local services. From the frontend root with an existing production build and public site key configured, run:

```bat
backend\.venv\Scripts\python -m pip install playwright
backend\.venv\Scripts\python -m playwright install chromium
backend\.venv\Scripts\python -m pytest -q verification\test_frontend_integration.py
```

For a separately located backend, set `VERNAL_TEST_BACKEND_DIR` to the directory containing its `app` and `tests` folders. These test-only tools are optional for installation.

## Deployment limitation

The existing local Next.js proxy connects directly to FastAPI. FastAPI derives the IP from the transport peer. With the documented loopback setup and Uvicorn proxy headers disabled, requests through Next.js appear under the proxy IP. The local top-IP report and IP block therefore share that address. A multi-client deployment needs verified client-IP handling at a trusted reverse proxy before its per-IP statistics and enforcement can distinguish clients.

## Source manifest


| File | Change |
| --- | --- |
| `src/app/admin/monitoring/page.tsx` | Added |
| `src/app/admin/security-configuration/page.tsx` | Updated |
| `src/app/api/admin/monitoring/route.ts` | Added |
| `src/app/api/auth/recovery/[operation]/route.ts` | Added |
| `src/app/api/vault/note/route.ts` | Added |
| `src/app/forgot-password/page.tsx` | Updated |
| `src/app/reset-password/page.tsx` | Updated |
| `src/app/vault/page.tsx` | Updated |
| `src/app/verify/login/page.tsx` | Updated |
| `src/app/verify/registration/page.tsx` | Updated |
| `src/components/vernal/DemoVault.tsx` | Updated |
| `src/components/vernal/PrivateNote.tsx` | Added |
| `src/components/vernal/RecoveryPanel.tsx` | Updated |
| `src/components/vernal/RegistrationCaptcha.tsx` | Updated |
| `src/components/vernal/RegistrationPanel.tsx` | Updated |
| `src/components/vernal/RegistrationVerification.tsx` | Updated |
| `src/components/vernal/SecurityMonitoring.tsx` | Added |
| `src/components/vernal/VaultSessionGate.tsx` | Updated |
| `src/components/vernal/VerificationPanel.tsx` | Updated |
| `src/components/vernal/monitoring.css` | Added |
| `src/lib/auth-flow.ts` | Updated |
| `src/lib/auth-proxy.ts` | Updated |
| `src/lib/password-recovery.ts` | Updated |
| `src/proxy.ts` | Added |
| `verification/test_frontend_integration.py` | Added browser integration tests |
