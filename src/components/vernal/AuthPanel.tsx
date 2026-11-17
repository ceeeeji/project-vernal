"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { authConnected, nextAuthPage, postAuth } from "../../lib/auth-flow";
import { PasswordField } from "./PasswordField";
import { Shell } from "./Shell";

export function AuthPanel({ mode }: { mode: "login" | "register" }) {
  const registering = mode === "register";
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const mismatch = registering && confirmation.length > 0 && confirmation !== password;
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending || !password || (registering && (!confirmation || mismatch))) return;
    setPending(true);
    setError("");
    try {
      // Without a service, open the next screen without transmitting any credentials.
      const reply = authConnected
        ? await postAuth(mode, { email: email.trim(), password })
        : { status: "verification_required" as const };
      const destination = nextAuthPage(mode, reply);
      setPassword("");
      setConfirmation("");
      router.push(destination);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Please try again.");
    } finally {
      setPending(false);
    }
  }

  function googleLogin() {
    if (authConnected) window.location.assign("/api/auth/google/start");
    else setError("Google sign-in is currently unavailable.");
  }

  return (
    <Shell section={mode}>
      <div className="vn-auth">
        <div className="vn-art" data-art={mode} aria-hidden="true"><div className="vn-glass" /></div>
        <section className="vn-auth-panel" aria-labelledby="auth-title">
          <h1 id="auth-title">{registering ? "Create account" : "Welcome back"}<em>.</em></h1>
          <p className="vn-muted">{registering ? "Set up your vernal login." : "Log in to your vernal vault."}</p>
          <form onSubmit={submit}>
            <label htmlFor="email">Email address</label>
            <input id="email" required type="email" value={email} onChange={event => setEmail(event.target.value)} autoComplete="username" placeholder="you@example.com" />
            <PasswordField id="password" label="Password"
              autoComplete={registering ? "new-password" : "current-password"}
              value={password} onChange={setPassword} />
            {!registering && <Link className="vn-forgot-link" href="/forgot-password">Forgot password?</Link>}
            {registering && (
              <PasswordField id="confirm" label="Confirm password" autoComplete="new-password"
                value={confirmation} onChange={setConfirmation}
                error={mismatch ? "The passwords don’t match yet." : undefined} />
            )}
            <div className="vn-auth-actions">
              {!registering && <button type="button" className="vn-btn vn-google" disabled={pending} onClick={googleLogin}>
                <svg viewBox="0 0 48 48" width="20" height="20" aria-hidden="true">
                  <path fill="#4285F4" d="M43.6 24.5c0-1.4-.1-2.8-.4-4.1H24v7.8h11a9.5 9.5 0 0 1-4.1 6.2v5.1h6.6c3.9-3.6 6.1-8.8 6.1-15Z"/>
                  <path fill="#34A853" d="M24 44c5.5 0 10.1-1.8 13.5-4.5l-6.6-5.1c-1.8 1.2-4.1 1.9-6.9 1.9-5.3 0-9.8-3.6-11.4-8.4H5.8v5.3A20.3 20.3 0 0 0 24 44Z"/>
                  <path fill="#FBBC05" d="M12.6 27.9a12 12 0 0 1 0-7.8v-5.3H5.8a20 20 0 0 0 0 18.4Z"/>
                  <path fill="#EA4335" d="M24 11.7c3 0 5.5 1 7.5 2.9l5.6-5.6A19.2 19.2 0 0 0 24 4 20.3 20.3 0 0 0 5.8 14.8l6.8 5.3c1.6-4.8 6.1-8.4 11.4-8.4Z"/>
                </svg>
                Log in using Google
              </button>}
              <button className="vn-btn vn-primary" disabled={pending || !email.trim() || !password || (registering && (!confirmation || mismatch))}>
                {pending ? "Please wait…" : registering ? "Create account" : "Log in"}
              </button>
              {error && <small role="alert" className="vn-auth-feedback">{error}</small>}
            </div>
          </form>
          <div className="vn-alternate">{registering ? "Already have an account?" : "New to vernal?"}{" "}
            <Link href={registering ? "/login" : "/register"}>{registering ? "Log in" : "Create an account"}</Link>
          </div>
        </section>
      </div>
    </Shell>
  );
}
