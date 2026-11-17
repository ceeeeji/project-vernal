"use client";

import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { authConnected, postAuth } from "../../lib/auth-flow";
import { Shell } from "./Shell";

export function VerificationPanel({ reason }: { reason: "registration" | "login" }) {
  const registration = reason === "registration";
  const [code, setCode] = useState("");
  const [pending, setPending] = useState<"verify" | "resend" | null>(null);
  const [message, setMessage] = useState("");
  const [cooldown, setCooldown] = useState(false);
  const router = useRouter();

  useEffect(() => {
    if (!cooldown) return;
    const timer = window.setTimeout(() => setCooldown(false), 30_000);
    return () => window.clearTimeout(timer);
  }, [cooldown]);

  async function request(action: "verify" | "resend") {
    if (pending || (action === "resend" && cooldown)) return;
    if (!authConnected) { setMessage("Email verification is currently unavailable."); return; }
    setPending(action);
    setMessage("");
    try {
      const reply = await postAuth(action, action === "verify" ? { code } : {});
      if (action === "verify" && reply.status === "authenticated") {
        setCode(""); router.replace("/vault");
      } else if (action === "resend" && reply.status === "resent") {
        setCode(""); setCooldown(true); setMessage("A new code is on its way.");
      } else {
        setMessage("We couldn’t complete that request. Please try again.");
      }
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Please try again.");
    } finally { setPending(null); }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (/^[0-9]{6}$/.test(code)) void request("verify");
  }

  return <Shell section="verify">
    <div className="vn-auth">
      <div className="vn-art" data-art={registration ? "register" : "login"} aria-hidden="true"><div className="vn-glass" /></div>
      <section className="vn-auth-panel" aria-labelledby="verify-title">
        <h1 id="verify-title">{registration ? "Verify your email" : "Confirm your sign-in"}<em>.</em></h1>
        <p className="vn-muted">{registration ? "Enter your six-digit email code to finish setting up your account." : "Enter your six-digit email code to confirm this sign-in."}</p>
        <form onSubmit={submit}>
          <label htmlFor="verification-code">Verification code</label>
          <input className="vn-code" id="verification-code" type="text" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" required placeholder="000000"
            value={code} onChange={event => setCode(event.target.value.replace(/[^0-9]/g, "").slice(0, 6))}/>
          <div className="vn-auth-actions">
            <button className="vn-btn vn-primary" disabled={!!pending || code.length !== 6}>{pending === "verify" ? "Verifying…" : "Verify and continue"}</button>
            <button type="button" className="vn-resend" disabled={!!pending || cooldown} onClick={() => void request("resend")}>{pending === "resend" ? "Sending…" : cooldown ? "Code requested" : "Resend code"}</button>
            <small role="status" aria-live="polite">{message}</small>
          </div>
        </form>
        <div className="vn-alternate"><Link href={registration ? "/register" : "/login"}>{registration ? "Back to registration" : "Back to login"}</Link></div>
      </section>
    </div>
  </Shell>;
}
