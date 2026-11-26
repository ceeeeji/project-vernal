# Vernal — final consolidated live testing checklist

Start with normal policy, separate admin and test-user browsers, controlled test accounts only, and fresh database backup. Use dummy test data. Never include secrets in screenshots. Record actual status codes, timestamps and evidence; automated tests used fake CAPTCHA/SMTP and SQLite, so these are not pre-passed.

## Resume original Phase 3G checkpoint
- [ ] 3G.5F: one initial OTP + up to three resends within window (shared account-wide cap may stop sooner if earlier sends occurred); fourth resend rejected (429 or button disabled, verify API separately).
- [ ] 3G.5B direct API expired OTP rejection; 3G.5A direct exhausted OTP rejection; 3G.5C direct cooldown rejection (429); confirm 3G.5E replay was before expiry and had expected 400 error. Earlier UI tests remain recorded separately.
- [ ] 3G.6: unknown username vs wrong password with fresh CAPTCHA, identical 401 message; avoid active IP block during comparison.
- [ ] 3G.7: link appears after 2 generic login failures.
- [ ] 3G.8–9: 3/6/9 failures → 15/30/60-second lockouts (normal mode); reload/bypass button cannot authenticate. One alert per tier with PHT/IP/user-agent; no attacker-visible alert status. Correct full OTP login resets failure state. Separate account and IP tests so IP threshold does not obscure tier tests.
- [ ] 3G.10: 10 wrong credential attempts across accounts in 10 min → IP ban for 10 min. Confirm new admin login is not exempt; already authenticated admin session remains active. Wait for expiry and verify. Local proxy may identify all clients as loopback; do not claim distinct IP enforcement until trusted proxy test.
- [ ] 3G.11: idle warning and expiry; passive polling does not extend; intentional activity extends; logout and back navigation blocked; old session cookie cannot be replayed.
- [ ] 3G.12–13: actual PostgreSQL concurrency (simultaneous OTP use, shared send/lockout counters, recovery grant use, note writes); trusted reverse proxy setup and client IP spoofing tests. Not covered by SQLite.
- [ ] 3H: nonadmin GET/PUT denied, missing session CSRF denied, demo configuration audit, restore normal mode and verify normal timers. Existing absolute deadlines not retroactively shortened/extended. Test actual timer changes without locking yourself out.

## Phase 4 recovery
- [ ] Direct Change Password access without grant blocked; unknown and known incorrect answer flows generic; CAPTCHA missing/invalid rejected; CSRF missing rejected. Confirm correct question selection and confirmation/validation. Wrong answers share account/IP failure limits; fresh CAPTCHA after each consumed question ticket.
- [ ] Actual reset email OTP delivered; no session before verification; login OTP cannot be used in reset. Incorrect attempts, expiration, cooldown, resend limit, prior OTP invalidation and replay rejected. Grant expires after 5 minutes, no bypass through reload/back. Direct API reset rejected before grant.
- [ ] Current and prior two passwords rejected, new valid password works, mismatch/weak rejected. Successful reset consumes grant, revokes existing sessions on all browsers and unused OTPs, old password fails, new password succeeds only after normal login OTP. Password-change email arrives. Confirm audit events without plaintext.

## Phase 5 monitoring
- [ ] Logged out 401, regular user 403, admin 200; denial and dashboard view events recorded. All summary, 24-hour chart, top IPs, flags, latest 50 events and four filters work; auto-refresh 60 seconds, no session activity from polling.
- [ ] Run `python -m app.monitor`. Generate controlled events for each of four patterns; verify flags are persisted and repeated run same Manila day writes no duplicates. Actual off-hours login or controlled test fixture needed; don't claim a live flag unless present. No HTTP route for script. No UI log edit/delete/clear.
- [ ] SQL injection input rejected safely. XSS payload typed as login username appears as text (no alert) in admin UI. Validate security headers on both backend and frontend. Safe diagnostics `backend/logs/security.log` outside web root, no sensitive values.

## Phase 6A encryption/log immutability
- [ ] Write dummy private note; reload and see plaintext only with owner session; another account sees only its own note. Logged out read denied, missing CSRF write denied. Inspect pgAdmin `vault_notes.ciphertext`: unreadable versioned encrypted value. Never enter actual passwords in demo notes.
- [ ] Schema check confirms enabled trigger. In pgAdmin using application role, execute `UPDATE public.activity_logs SET details = details WHERE false;` and `DELETE FROM public.activity_logs WHERE false;` separately. Both must raise `Activity log is append-only` despite matching no rows, because trigger is statement-level. Do not run destructive statements against production. Check TRUNCATE trigger presence via schema/catalog; no need to truncate. Check owner privilege limitations; production needs restricted role. Verify new log inserts still succeed.
- [ ] Verify no real secrets in Git history (including previous commits), `.env` and log files ignored, no secret visible in frontend bundle. Preserve evidence locally. Confirm privacy notice accurately describes encryption, logs, retention/contact. Verify instructor acceptance of Turnstile and field proposal; don't assert full compliance until resolved.

End: restore normal timers, disable demo mode, rerun tests, capture actual terminal results and actual browser evidence. Prepare explanation and practice modifying code yourself for the instructor's live requirement.
