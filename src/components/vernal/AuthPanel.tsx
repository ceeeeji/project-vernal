"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { AuthError, errorText, postAuth, saveLogin } from "../../lib/auth-flow";
import { challengeFrom } from "../../lib/registration";
import { useCountdown } from "../../lib/use-countdown";
import { RegistrationCaptcha } from "./RegistrationCaptcha";
import { PasswordField } from "./PasswordField";
import { AuthTour } from "./AuthTour";
import { Shell } from "./Shell";

const RETRY_KEY = "vernal.login.retryAt";

function storeRetry(deadline: number) {
  try {
    if (deadline > Date.now()) sessionStorage.setItem(RETRY_KEY, String(deadline));
    else sessionStorage.removeItem(RETRY_KEY);
  } catch { /* Server remains authoritative. */ }
}

export function AuthPanel({ mode, passwordChanged = false }: { mode: "login"; passwordChanged?: boolean }) {
  const [password, setPassword] = useState("");
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  const [token, setToken] = useState("");
  const [generation, setGeneration] = useState(0);
  const [failures, setFailures] = useState(0);
  const [retryAt, setRetryAt] = useState(0);
  const [credentialError, setCredentialError] = useState(false);
  const [attemptsRemaining, setAttemptsRemaining] = useState<number | null>(null);
  const wait = useCountdown(retryAt);
  const lock = useRef(false);

  useEffect(() => {
    try {
      const deadline = Number(sessionStorage.getItem(RETRY_KEY));
      if (Number.isFinite(deadline) && deadline > Date.now()) {
        setRetryAt(deadline);
        setFailures(2);
      } else storeRetry(0);
    } catch { /* Storage may be unavailable. */ }
  }, []);

  useEffect(() => {
    if (retryAt && wait === 0 && Date.now() >= retryAt) storeRetry(0);
  }, [retryAt, wait]);

  const timeLeft = `${String(Math.floor(wait / 60)).padStart(2, "0")}:${String(wait % 60).padStart(2, "0")}`;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (lock.current || Date.now() < retryAt || !username || !password || !token) return;
    lock.current = true;
    setPending(true);
    setRetryAt(0);
    setToken("");
    setError("");
    setCredentialError(false);
    setAttemptsRemaining(null);
    try {
      const reply = await postAuth("login", { username, password, captcha_token: token });
      storeRetry(0);
      saveLogin({ ...challengeFrom(reply), failures: 0 });
      setPassword("");
      router.push("/verify/login");
    } catch (error) {
      if (error instanceof AuthError && error.status === 401) {
        setFailures(n => n + 1);
        setCredentialError(true);
        setAttemptsRemaining(error.ipAttemptsRemaining);
        setError("Invalid username, email, or password.");
      } else {
        if (error instanceof AuthError && error.status === 429 && error.retryAt > Date.now()) {
          setRetryAt(error.retryAt);
          storeRetry(error.retryAt);
          setFailures(n => Math.max(n, 2));
        } else setError(errorText(error));
      }
    } finally {
      setGeneration(n => n + 1);
      setPending(false);
      lock.current = false;
    }
  }

  return (
    <Shell section={mode}>
      <div className="vn-auth va-layout">
        <AuthTour />
        <section className="vn-auth-panel" aria-labelledby="auth-title">
          <h1 id="auth-title">Welcome back<em>.</em></h1>
          <p className="vn-muted">Log in to your vernal vault.</p>
          {passwordChanged && <p role="status" className="vn-password-changed">Successfully Change Password. Log in using your new password.</p>}
          <form onSubmit={submit}>
            {wait > 0 ? (
              <div className="vn-login-alert vn-login-alert-error" role="group" aria-label="Temporary sign-in restriction">
                <strong role="status">Too many attempts.</strong>
                <span>Try again in <em aria-live="off">{timeLeft}</em>.</span>
              </div>
            ) : error && credentialError ? (
              <div className="vn-login-alert vn-login-alert-error" role="alert">
                <strong>Invalid username, email, or password.</strong>
                {attemptsRemaining !== null && attemptsRemaining > 0 && <span>{attemptsRemaining} {attemptsRemaining === 1 ? "attempt" : "attempts"} remaining before IP restriction.</span>}
              </div>
            ) : error ? <div role="alert" className="vn-feedback"><strong>Sign-in needs attention</strong>{error}</div> : retryAt > 0 ? <p className="vn-login-ready" role="status">You can try signing in again.</p> : null}
            <label htmlFor="username">Username or email</label>
            <input id="username" required type="text" maxLength={255} value={username} onChange={event => setUsername(event.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} placeholder="Username or email" />
            <PasswordField id="password" label="Password"
              autoComplete="current-password"
              value={password} onChange={setPassword} />
            {failures >= 2 && <Link className="vn-forgot-link" href="/forgot-password">Forgot password?</Link>}
            <RegistrationCaptcha key={generation} action="login" onToken={setToken}/>
            <div className="vn-auth-actions">
              <button type="button" className="vn-btn vn-google" disabled title="Google sign-in is currently unavailable">
                <svg viewBox="0 0 48 48" width="20" height="20" aria-hidden="true">
                  <path fill="#4285F4" d="M43.6 24.5c0-1.4-.1-2.8-.4-4.1H24v7.8h11a9.5 9.5 0 0 1-4.1 6.2v5.1h6.6c3.9-3.6 6.1-8.8 6.1-15Z"/>
                  <path fill="#34A853" d="M24 44c5.5 0 10.1-1.8 13.5-4.5l-6.6-5.1c-1.8 1.2-4.1 1.9-6.9 1.9-5.3 0-9.8-3.6-11.4-8.4H5.8v5.3A20.3 20.3 0 0 0 24 44Z"/>
                  <path fill="#FBBC05" d="M12.6 27.9a12 12 0 0 1 0-7.8v-5.3H5.8a20 20 0 0 0 0 18.4Z"/>
                  <path fill="#EA4335" d="M24 11.7c3 0 5.5 1 7.5 2.9l5.6-5.6A19.2 19.2 0 0 0 24 4 20.3 20.3 0 0 0 5.8 14.8l6.8 5.3c1.6-4.8 6.1-8.4 11.4-8.4Z"/>
                </svg>
                Log in using Google
              </button>
              <button className="vn-btn vn-primary" disabled={pending || !username || !password || !token || wait > 0}>
                {pending ? "Please wait…" : "Log in"}
              </button>
            </div>
          </form>
          <div className="vn-alternate">New to vernal?{" "}
            <Link href="/register">Create an account</Link>
          </div>
        </section>
      </div>
    </Shell>
  );
}
