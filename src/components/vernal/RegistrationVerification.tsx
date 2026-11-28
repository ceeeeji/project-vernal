"use client";
import { OtpField } from "./OtpField";
import { useEffect, useRef, useState, useSyncExternalStore, type FormEvent } from "react";
import Link from "next/link";
import { challengeFrom, recall, RegistrationError, remember, submitRegistration, type Challenge } from "../../lib/registration";
import { RegistrationCaptcha } from "./RegistrationCaptcha";
import { AuthTour } from "./AuthTour";
import { Shell } from "./Shell";

const subscribe = () => () => {};
export function RegistrationVerification() {
  const hydrated = useSyncExternalStore(subscribe, () => true, () => false);
  return hydrated ? <VerificationForm/> : null;
}
function VerificationForm() {
  const [challenge, setChallenge] = useState(recall);
  const [now, setNow] = useState(Date.now);
  const [code, setCode] = useState("");
  const [token, setToken] = useState("");
  const [resending, setResending] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const [active, setActive] = useState(false);
  const [message, setMessage] = useState("");
  const [success, setSuccess] = useState(false);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  const expired = !!challenge && now >= Date.parse(challenge.expires_at);
  const wait = challenge ? Math.max(0,Math.ceil((Date.parse(challenge.next_resend_at)-now)/1000)) : 0;
  function replace(value: Challenge) { remember(value); setChallenge(value); setNow(Date.now()); }
  async function send(event: FormEvent) {
    event.preventDefault();
    if (!challenge || lock.current) return;
    const at = Date.now();
    if (resending ? at < Date.parse(challenge.next_resend_at) || !token :
        at >= Date.parse(challenge.expires_at) || !/^\d{6}$/.test(code)) return;
    lock.current = true; setBusy(true); setMessage(""); setSuccess(false);
    try {
      if (resending) {
        const submissionToken = token;
        setToken("");
        const data = await submitRegistration("resend-registration-otp", { challenge_id: challenge.challenge_id, captcha_token: submissionToken });
        replace(challengeFrom(data)); setCode(""); setResending(false);
        setSuccess(true); setMessage(data.message);
      } else {
        const data = await submitRegistration("verify-registration", { challenge_id: challenge.challenge_id, otp: code });
        remember(null); setChallenge(null); setActive(true); setCode(""); setMessage(data.message);
      }
    } catch (error) {
      if (resending && error instanceof RegistrationError && error.retryAfter > 0)
        replace({ ...challenge, next_resend_at: new Date(Math.max(Date.parse(challenge.next_resend_at), Date.now()+error.retryAfter*1000)).toISOString() });
      setMessage(error instanceof RegistrationError ? (Object.values(error.fields)[0] || error.message)
        : error instanceof Error ? error.message : "The request could not be completed.");
    } finally {
      if (resending) { setToken(""); setAttempt(n => n+1); }
      lock.current = false; setBusy(false);
    }
  }
  return <Shell section="verify"><div className="vn-auth va-layout">
    <AuthTour />
    <section className="vn-auth-panel"><h1>{active ? "Account activated" : "Verify your email"}<em>.</em></h1>
    {active ? <><p role="status">{message}</p><Link className="vn-btn vn-primary" href="/login">Log in</Link></>
      : challenge ? <><p className="vn-muted">{expired ? "Your code has expired. Request a new one to continue." : "Enter the six-digit code sent to your email."}</p>
        <form onSubmit={send}>{resending ? <><label>Security check for a new code</label><RegistrationCaptcha action="registration_resend" key={attempt} onToken={setToken}/></>
          : <><label htmlFor="verification-code">Verification code</label>
          <OtpField id="verification-code" value={code} onChange={setCode} disabled={busy || expired}/></>}
          <div className="vn-auth-actions"><button className="vn-btn vn-primary"
            disabled={busy || (resending ? !token || wait > 0 : expired || code.length !== 6)}>
            {busy ? "Please wait…" : resending ? "Send new code" : "Verify email"}</button>
          <button className="vn-resend" type="button" disabled={busy || (!resending && wait > 0)}
            onClick={() => { setResending(!resending); setToken(""); setMessage(""); }}>
            {resending ? "Back to verification" : wait ? `Resend in ${wait}s` : "Resend code"}</button>
          {resending && wait > 0 && <small>Try again in {wait}s.</small>}
          {message && <div className="vn-feedback" data-success={success} role={success ? "status" : "alert"}><strong>{success ? "Code sent" : "Verification needs attention"}</strong>{message}</div>}</div></form></>
      : <p>Start registration to receive a verification code. <Link href="/register">Create account</Link></p>}
    </section></div></Shell>;
}
