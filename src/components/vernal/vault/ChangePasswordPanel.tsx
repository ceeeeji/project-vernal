"use client";

import { useRef, useState, type FormEvent } from "react";
import { accountPasswordChange, AuthError, errorText, notifySessionChange } from "../../../lib/auth-flow";
import { finishPasswordChange } from "../../../lib/password-change-transition";
import { challengeFrom, strength, type Challenge } from "../../../lib/registration";
import { useCountdown } from "../../../lib/use-countdown";
import { Dialog } from "./Panels";
import { OtpField } from "../OtpField";
import { Icon } from "./Icons";

function PasswordField({ label, value, change, current = false }: { label: string; value: string; change: (v: string) => void; current?: boolean }) {
  const [visible, setVisible] = useState(false);
  return <label className="vd-pc-field">{label}<span className="vd-editor-pass"><input type={visible ? "text" : "password"} required autoComplete={current ? "current-password" : "new-password"} maxLength={64} value={value} onChange={e => change(e.target.value)}/><button type="button" aria-label={`${visible ? "Hide" : "Show"} ${label.toLowerCase()}`} onClick={() => setVisible(v => !v)}><Icon name={visible ? "hidden" : "eye"}/></button></span></label>;
}

export function ChangePasswordPanel({ close }: { close: () => void }) {
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [otp, setOtp] = useState("");
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [retryAt, setRetryAt] = useState(0);
  const [failed, setFailed] = useState(0);
  const running = useRef(false);
  const expiry = useCountdown(challenge ? Date.parse(challenge.expires_at) : 0);
  const resendWait = useCountdown(Math.max(retryAt, challenge ? Date.parse(challenge.next_resend_at) : 0));
  const grade = strength(password);
  const done = !!challenge && (expiry === 0 || failed >= 3);
  function restart() { setChallenge(null); setCurrent(""); setOtp(""); setFailed(0); setError(""); setPassword(""); setConfirmation(""); }
  function report(e: unknown) {
    if (e instanceof AuthError && e.status === 401) { notifySessionChange(); window.location.replace("/login"); return; }
    if (e instanceof AuthError && e.retryAt) setRetryAt(e.retryAt);
    setError(errorText(e));
  }
  async function send(resend = false) {
    if (running.current) return;
    running.current = true; setBusy(true); setError("");
    try {
      const result = await accountPasswordChange(resend ? "resend" : "start", resend ? { challenge_id: challenge?.challenge_id } : { current_password: current });
      setChallenge(challengeFrom(result)); setCurrent(""); setOtp(""); setFailed(0); setRetryAt(0);
    } catch (e) { report(e); }
    finally { running.current = false; setBusy(false); }
  }
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault(); if (running.current) return;
    if (grade === "Weak" || password !== confirmation) { setError("Choose a medium or strong password and make sure both entries match."); return; }
    if (!challenge) { if (!current) return; await send(); return; }
    if (done || !/^\d{6}$/.test(otp)) { setError("Enter a valid six-digit verification code."); return; }
    running.current = true; setBusy(true); setError("");
    try {
      await accountPasswordChange("complete", { challenge_id: challenge.challenge_id, otp, password, password_confirmation: confirmation });
      setCurrent(""); setPassword(""); setConfirmation(""); setOtp(""); finishPasswordChange();
    } catch (e) {
      if (e instanceof AuthError && e.status === 400) {
        if (/reuse a recent password/i.test(e.message)) { setFailed(3); }
        else setFailed(n => n + 1);
        setOtp("");
      }
      report(e);
    } finally { running.current = false; setBusy(false); }
  }
  return <Dialog title="Change password" className="vd-account-dialog vd-pc-dialog" close={() => { if (!running.current) close(); }}>
    <div className="vd-account-body" data-session-control>
      <p className="vd-account-intro">{challenge ? "Enter the six-digit code sent to your registered email. Your password changes only after verification." : "Verify your current password, choose a new one, and confirm the change by email."}</p>
      <div className="vd-pc-steps" aria-label="Progress"><span data-active={!challenge}>1 · Password</span><span data-active={!!challenge}>2 · Email verification</span></div>
      <form onSubmit={submit}>
        <fieldset disabled={busy} className="vd-pc-fields">
          {!challenge ? <>
            <PasswordField label="Current password" value={current} change={setCurrent} current/>
            <PasswordField label="New password" value={password} change={setPassword}/>
            <div className="vd-pc-strength" data-grade={password ? grade : ""}><div aria-hidden="true"><i/><i/><i/></div><small>{password ? `Password strength: ${grade}` : "Use 8–64 characters and a mix of character types, including a symbol."}</small></div>
            <PasswordField label="Confirm new password" value={confirmation} change={setConfirmation}/>
            <p className="vd-pc-note">You cannot reuse any of your last three passwords.</p>
          </> : <>
            <label className="vd-pc-field" htmlFor="account-password-otp">Email verification code</label><OtpField id="account-password-otp" value={otp} onChange={setOtp} disabled={busy || done}/>
            <p className="vd-pc-note" role="status">{done ? "This code can no longer be used. Start again." : `Code expires in ${Math.floor(expiry/60)}:${String(expiry%60).padStart(2,"0")}.`}</p>
            {!done && <button type="button" disabled={resendWait>0} onClick={() => void send(true)}>{resendWait ? `Resend in ${resendWait}s` : "Resend code"}</button>}
          </>}
        </fieldset>
        {error && <div className="vn-feedback" role="alert"><strong>Password change needs attention</strong>{error}</div>}
        <footer><button type="button" disabled={busy} onClick={challenge ? restart : close}>{challenge ? "Start again" : "Back"}</button><button className="vd-primary" disabled={busy || done || (!challenge && resendWait>0)}>{busy ? "Please wait…" : challenge ? "Verify & update password" : resendWait ? `Try again in ${resendWait}s` : "Send verification code"}</button></footer>
      </form>
    </div>
  </Dialog>;
}
