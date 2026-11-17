"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { completePasswordReset, requestPasswordReset } from "../../lib/password-recovery";
import { PasswordField } from "./PasswordField";
import { Shell } from "./Shell";

type Step = "request" | "check-email" | "loading" | "reset" | "invalid" | "changed";

const messages: Record<Step, [string, string]> = {
  request: ["Forgot password?", "Enter the email address you use for vernal. We’ll send instructions to reset your password."],
  "check-email": ["Check your email", "If an account uses that address, you’ll receive a password reset link. Check your spam folder, too."],
  loading: ["Reset your password", "Opening your reset link…"],
  reset: ["Set a new password", "Choose a new password for your vernal account."],
  invalid: ["Request a new link", "Open the reset link from your email, or request a fresh one if it has expired or already been used."],
  changed: ["Password changed", "You can now log in with your new password."],
};

export function RecoveryPanel({ reset = false }: { reset?: boolean }) {
  const [step, setStep] = useState<Step>(reset ? "loading" : "request");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const token = useRef("");
  const initialized = useRef(false);
  const mismatch = confirm.length > 0 && confirm !== password;

  useEffect(() => {
    if (!reset || initialized.current) return;
    initialized.current = true;
    token.current = new URLSearchParams(window.location.hash.slice(1)).get("token") || "";
    if (window.location.hash) {
      window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
    }
    setStep(token.current ? "reset" : "invalid");
  }, [reset]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    setError(""); setPending(true);
    try {
      if (step === "request") {
        await requestPasswordReset(email);
        setStep("check-email");
      } else if (step === "reset" && token.current && password && password === confirm) {
        const result = await completePasswordReset(token.current, password);
        token.current = ""; setPassword(""); setConfirm("");
        setStep(result === "changed" ? "changed" : "invalid");
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Please try again.");
    } finally { setPending(false); }
  }

  const [title, description] = messages[step];
  return <Shell section="recovery">
    <div className="vn-auth">
      <div className="vn-art" data-art="login" aria-hidden="true"><div className="vn-glass" /></div>
      <section className="vn-auth-panel" aria-labelledby="recovery-title">
        <h1 id="recovery-title" aria-live="polite">{title}</h1>
        <p className="vn-muted">{description}</p>
        {(step === "request" || step === "reset") && <form onSubmit={submit}>
          {step === "request" ? <>
            <label htmlFor="recovery-email">Email address</label>
            <input id="recovery-email" type="email" autoComplete="email" required value={email}
              readOnly={pending} onChange={event => setEmail(event.target.value)} placeholder="you@example.com" />
          </> : <>
            <PasswordField id="new-password" label="New password" autoComplete="new-password" value={password} onChange={setPassword} />
            <PasswordField id="confirm" label="Confirm new password" autoComplete="new-password" value={confirm}
              onChange={setConfirm} error={mismatch ? "The passwords don’t match yet." : undefined} />
          </>}
          <div className="vn-auth-actions">
            <button className="vn-btn vn-primary" disabled={pending || (step === "request" ? !email.trim() : !password || !confirm || mismatch)}>
              {step === "request" ? pending ? "Requesting link…" : "Send reset link" : pending ? "Saving…" : "Save new password"}
            </button>
            {error && <small role="alert" className="vn-auth-feedback">{error}</small>}
          </div>
        </form>}
        {step === "check-email" && <div className="vn-auth-actions">
          <button className="vn-btn vn-secondary vn-recovery-action" onClick={() => {setError(""); setStep("request");}}>Try another email address</button>
        </div>}
        {step === "invalid" && <div className="vn-auth-actions"><Link className="vn-btn vn-primary" href="/forgot-password">Request a reset link</Link></div>}
        <div className="vn-alternate"><Link href="/login">Back to login</Link></div>
      </section>
    </div>
  </Shell>;
}
