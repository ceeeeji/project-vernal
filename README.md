# vernal

**Secure registration, authentication and monitoring system**  
IT 107 — Information Assurance and Security 1 · BS Information Technology  
Caraga State University · First Semester, A.Y. 2026–2027

## Overview

vernal is a security-focused academic web application with a password-manager-inspired interface. It demonstrates how user accounts can be protected through server-side validation, email verification, multi-step authentication, password recovery, encrypted private storage and security monitoring.

The project prioritizes authentication and security controls over a full commercial password-management service. The private vault note is persisted and encrypted by the backend. The other sample credential entries in the vault illustrate the interface and are held in frontend state; they are not an encrypted credential database. Do not enter real account credentials into the demonstration vault.

## Features

### User accounts

- Registration with personal details, optional middle initial, privacy consent and three distinct security questions selected from eight options.
- CAPTCHA-protected registration, availability checking, login and password recovery.
- Six-digit email OTP for registration, login, recovery and signed-in password changes.
- Login using a username or email address; a session is established only after OTP verification.
- Progressive account lockouts, IP-based restrictions and security alert emails.
- Password recovery using a registered security question followed by email OTP.
- Signed-in password changes requiring the current password and an email OTP.
- Recent-password reuse prevention and session revocation after password replacement.
- Password generator, demonstration vault interface and an owner-only encrypted private note.

### Administrator tools

- Read-only security monitoring dashboard with daily statistics, hourly failed-login chart, top IP addresses, security flags, recent events and filters.
- Automatic monitoring refresh every 60 seconds without deliberately extending the idle session.
- Separate development-only security configuration interface for adjustable demonstration timers.
- Command-line monitoring tool that scans the previous 24 hours of activity and records suspicious patterns.

## Technology stack

| Layer | Technology |
| --- | --- |
| Frontend | Next.js, React, TypeScript, CSS |
| Backend | Python, FastAPI, Uvicorn, Pydantic |
| Database | PostgreSQL, SQLAlchemy, psycopg, Alembic |
| Bot protection | Cloudflare Turnstile (backend also supports Google reCAPTCHA v2) |
| Email | SMTP with encrypted transport; Gmail App Password supported |
| Password and answer storage | Argon2id |
| OTP protection | Keyed HMAC-SHA-256 |
| Private-note encryption | AES-256-GCM |
| Backend tests | pytest, FastAPI TestClient |
| Version control | Git and GitHub |

## Architecture

```text
Browser
  |  Next.js pages and same-origin API requests
  v
Next.js frontend / API proxy
  |  HTTP requests to configured backend origin
  v
FastAPI application
  |-- PostgreSQL (accounts, sessions, OTPs, audit logs, encrypted notes)
  |-- Cloudflare Turnstile (server-side token validation)
  `-- SMTP service (verification codes and security notifications)

Administrator -> monitoring dashboard
Operator      -> python -m app.monitor -> PostgreSQL security flags
```

The backend is responsible for authorization and security enforcement. Frontend timers, form restrictions and navigation are not substitutes for server-side checks.

## Security protections

| Protection | Implementation |
| --- | --- |
| 1. SQL injection | SQLAlchemy parameterized queries and validated inputs. |
| 2. Cross-site scripting (XSS) | React text rendering, input validation, and JSON API responses; untrusted log content is treated as data. |
| 3. CSRF | Signed pre-login CSRF tokens and separate session-bound tokens for authenticated writes. |
| 4. Username enumeration | Generic login failures and dummy password verification; CAPTCHA and quotas protect intentional registration availability checks. Recovery uses decoy questions for unknown accounts. |
| 5. IP blocking | Server-side rolling failure counters and temporary IP bans. |
| 6. Session hardening | Opaque session tokens, hashed token storage, HttpOnly/SameSite cookies, idle expiry, revocation and Secure cookies outside development. |
| 7. Password history | Current and two preceding password hashes are retained for recent-password reuse prevention. |
| 8. Registration honeypot | Hidden field detects automated submissions. |
| 9. Append-only activity logs | Insert-only logging, PostgreSQL triggers blocking UPDATE, DELETE and TRUNCATE, read-only administrator interface. |
| 10. Secure error handling | Generic unexpected-error responses and sanitized local diagnostic logging. |
| 11. Secrets management | Private environment files; committed sample configuration uses placeholders only. |
| 12. Security headers | Frame denial, MIME-sniffing prevention, referrer policy and cache restrictions for sensitive routes. |
| 13. Encryption at rest | Owner-bound AES-256-GCM encryption with random nonces for private vault notes. |

These controls describe the implementation, not a guarantee of production security. See [backend documentation](backend/README.md) for normal policy values and limitations.

## Project structure

```text
vernal/
├── backend/
│   ├── app/                  # FastAPI routes and security services
│   ├── alembic/              # Database migrations
│   ├── tests/                # Automated backend tests
│   ├── .env.example         # Public configuration template
│   ├── requirements.txt
│   ├── alembic.ini
│   └── README.md
├── database/
│   └── vernal_submission.sql # Sanitized submission dump (place here)
├── public/                   # Frontend static assets
├── src/
│   ├── app/                  # Next.js pages and API proxy routes
│   ├── components/vernal/    # Forms, vault and admin components
│   ├── lib/                  # Frontend API and validation utilities
│   └── proxy.ts              # Frontend response security headers
├── package.json
├── package-lock.json
└── README.md
```

## Local installation (Windows)

### Prerequisites

- Git and a Node.js release compatible with the installed Next.js version (Node.js 22 LTS or another supported release).
- Python (the project was developed using Python 3.14).
- PostgreSQL (the submission schema was exported from PostgreSQL 18.3).
- A configured Turnstile widget for the local frontend hostname and an SMTP inbox/account.

### 1. Get the repository

Clone this repository using its GitHub **Code** button, or download the source and extract it. Open a Command Prompt terminal in the project root. Keep the directory names shown above.

### 2. Configure the backend and database

Follow [backend/README.md](backend/README.md) to create the local PostgreSQL database and role, install Python dependencies, configure `backend/.env`, and apply migrations. Start the backend from `backend/` with the activated virtual environment:

```bat
python -m uvicorn app.main:app --reload --no-proxy-headers
```

Local backend: `http://127.0.0.1:8000`  
Health check: `http://127.0.0.1:8000/api/health`  
Swagger UI: `http://127.0.0.1:8000/docs`

### 3. Configure the frontend

Create `.env.local` in the repository root, next to `package.json`:

```dotenv
VERNAL_API_ORIGIN=http://127.0.0.1:8000
NEXT_PUBLIC_TURNSTILE_SITE_KEY=replace_with_your_public_site_key
```

The public site key belongs in the frontend; the Turnstile **secret** belongs only in `backend/.env`. Use the same Turnstile widget for both. Ensure the widget permits your frontend hostname (such as `localhost`).

In a second Command Prompt terminal in the project root:

```bat
npm ci
npm run dev
```

If no lockfile is present, use `npm install` instead. Open `http://localhost:3000`. Keep the hostname consistent with the CAPTCHA configuration and recovery URL.

### 4. Create local demonstration accounts

Register three dedicated test accounts using email inboxes you control, then verify each account by email OTP. Keep their passwords and answers private. The administrator role is provisioned by the database operator, not by public registration. See the backend README for the provisioning procedure. Do not promote a real production account merely to test administration.

## Database submission

`database/vernal_submission.sql` is a readable PostgreSQL schema export with explicitly synthetic test records. It contains the database structure and examples for the required security tables. The fixture accounts are not intended for login, and the records are not evidence of actual user activity.

Restore the file into a **new, empty database**, never the live `vernal_db`. See the backend README for the alternative restore procedure. A new installation may instead use Alembic migrations and register its own test accounts. The private database used for the presentation must not be published with live personal data, authentication records or secrets.

## Testing and monitoring

Run the backend suite from `backend/` with the virtual environment activated:

```bat
python -m pytest -q
python -m app.check_registration_schema
python -m app.monitor
```

Run frontend checks from the repository root:

```bat
npm run lint
npx tsc --noEmit
npm run build
```

The CLI monitor is separate from the web application and writes deduplicated security flags. The administrator dashboard reads these records; refreshing the dashboard does not itself execute the monitor.

For functional verification, use dedicated accounts to test registration, OTP, recovery, password changes, lockouts, IP restrictions, session expiry, administrator authorization and owner-only encrypted notes. Automated testing does not replace browser, PostgreSQL, SMTP and CAPTCHA integration testing.

## Security and privacy notes

This is a local academic prototype, not a production password manager or a zero-knowledge vault. Private-note encryption protects stored content when the key is kept separately; the running backend can decrypt authorized notes. Registration availability and recovery question selection have residual enumeration risks. The database owner can override audit triggers. A production deployment requires restricted database roles, HTTPS, verified reverse-proxy configuration, retention rules and further concurrency and security testing.

Keep `.env`, `.env.local`, virtual environments, build output, private SQL backups and diagnostic logs out of Git. Never commit real passwords, SMTP App Passwords, OTP secrets, encryption keys or active session data. Use `.env.example` as the public sample, and review Git history for accidental secret exposure. Do not rotate an encryption key without preserving the ability to decrypt existing data.

## Academic submission

Prepared for IT 107 — Information Assurance and Security 1. The system presentation was reported passed by the project author. The editable Word documentation contains the proposal, threat model, design decisions, privacy note, validation mapping and development journal. The Git repository and sanitized SQL file are the accompanying technical deliverables.
