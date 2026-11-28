"use client";

import { OtpField } from "./OtpField";
import Link from "next/link";
import { useRef, useState, useSyncExternalStore, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { AuthError, errorText, notifySessionChange, postAuth, readLogin, saveLogin, sessionFrom } from "../../lib/auth-flow";
import { challengeFrom } from "../../lib/registration";
import { useCountdown } from "../../lib/use-countdown";
import { RegistrationCaptcha } from "./RegistrationCaptcha";
import { AuthTour } from "./AuthTour";
import { Shell } from "./Shell";

const subscribe = () => () => {};
export function VerificationPanel() {
  const hydrated = useSyncExternalStore(subscribe, () => true, () => false);
  return hydrated ? <VerificationForm/> : null;
}
function VerificationForm() {
  const router = useRouter();
  const [challenge, setChallenge] = useState(readLogin);
  const [code, setCode] = useState("");
  const [resend, setResend] = useState(false);
  const [token, setToken] = useState("");
  const [generation, setGeneration] = useState(0);
  const [busy, setBusy] = useState(false);
  const [retryAt, setRetryAt] = useState(0);
  const [message, setMessage] = useState("");
  const [success, setSuccess] = useState(false);
  const lock = useRef(false);
  const expiresAt = Date.parse(challenge?.expires_at || "") || 0;
  const resendAt = Date.parse(challenge?.next_resend_at || "") || 0;
  const remaining = useCountdown(expiresAt);
  const wait = useCountdown(Math.max(retryAt, resendAt));
  const blocked = useCountdown(retryAt);

  function replace(value: ReturnType<typeof readLogin>) { saveLogin(value); setChallenge(value); }

  async function submit(event: FormEvent) {
    event.preventDefault();
    const now = Date.now();
    if (!challenge || lock.current || now >= expiresAt || now < retryAt ||
        (resend ? !token || now < resendAt : !/^\d{6}$/.test(code))) return;
    lock.current = true;
    setBusy(true);
    setMessage(""); setSuccess(false);
    try {
      if (resend) {
        setToken("");
        const result = await postAuth("resend-login-otp", { challenge_id: challenge.challenge_id, captcha_token: token });
        replace({ ...challengeFrom(result), failures: 0 });
        setCode(""); setResend(false); setSuccess(true); setMessage("A new code has been sent. Use the latest email.");
      } else {
        sessionFrom(await postAuth("verify-login", { challenge_id: challenge.challenge_id, otp: code }));
        replace(null); setCode(""); notifySessionChange(); router.replace("/vault");
      }
    } catch (err) {
      if (err instanceof AuthError && err.status === 429) {
        if (resend && err.retryAt && /requesting another code/i.test(err.message)) {
          replace({ ...challenge, next_resend_at: new Date(Math.max(resendAt, err.retryAt)).toISOString() });
        } else setRetryAt(err.retryAt);
      }
      if (err instanceof AuthError && err.status === 400 && (!resend || !/captcha/i.test(err.message))) {
        setCode("");
        const failures = challenge.failures + 1;
        if (resend || failures >= 3) replace(null);
        else replace({ ...challenge, failures });
      }
      setMessage(errorText(err));
    } finally {
      if (resend) { setToken(""); setGeneration(n => n + 1); }
      lock.current = false; setBusy(false);
    }
  }

  return <Shell section="verify"><div className="vn-auth va-layout">
    <AuthTour />
    <section className="vn-auth-panel" aria-labelledby="verify-title">
      <h1 id="verify-title">Confirm your sign-in<em>.</em></h1>
      {(!challenge || !remaining) ? <p role="status">Sign in again to request a new verification code.</p> :
        <><p className="vn-muted">Enter the six-digit code sent to your email. It expires in {Math.floor(remaining / 60)}:{String(remaining % 60).padStart(2,"0")}.</p>
          <form onSubmit={submit}>
            {resend ? <><span>Security check for a new code</span><RegistrationCaptcha key={generation} action="login_resend" onToken={setToken}/></> :
              <><label htmlFor="verification-code">Verification code</label>
                <OtpField id="verification-code" value={code} onChange={setCode} disabled={busy}/></>}
            <div className="vn-auth-actions">
              <button className="vn-btn vn-primary" disabled={busy || !!blocked || (resend ? !token || !!wait : code.length !== 6)}>
                {busy ? "Please wait…" : blocked ? `Try again in ${blocked}s` : resend ? (wait ? `Send in ${wait}s` : "Send new code") : "Verify and continue"}
              </button>
              <button type="button" className="vn-resend" disabled={busy || (!resend && !!wait)}
                onClick={() => { setToken(""); setResend(!resend); setMessage(""); }}>
                {resend ? "Back to verification" : wait ? `Resend in ${wait}s` : "Resend code"}
              </button>
            </div>
          </form></>}
      {message && <div className="vn-feedback" data-success={success} role={success ? "status" : "alert"}><strong>{success ? "Code sent" : "Verification needs attention"}</strong>{message}</div>}
      <div className="vn-alternate"><Link href="/login">Back to login</Link></div>
    </section></div></Shell>;
}
