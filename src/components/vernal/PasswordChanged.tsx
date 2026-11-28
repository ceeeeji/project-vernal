"use client";

import { useEffect, useState } from "react";
import { Shell } from "./Shell";
import { useCountdown } from "../../lib/use-countdown";
import { continueAfterPasswordChange, passwordChangeDeadline, REDIRECT_SECONDS } from "../../lib/password-change-transition";
import "./password-changed.css";

export function PasswordChanged() {
  const [deadline, setDeadline] = useState<number | null>(null);
  const seconds = Math.min(REDIRECT_SECONDS, useCountdown(deadline ?? 0));

  useEffect(() => {
    const end = passwordChangeDeadline();
    if (end === null) {
      window.location.replace("/login");
      return;
    }
    if (end <= Date.now()) {
      continueAfterPasswordChange();
      return;
    }
    setDeadline(end);
    const timeout = window.setTimeout(continueAfterPasswordChange, Math.max(0, end - Date.now()));
    return () => window.clearTimeout(timeout);
  }, []);

  if (deadline === null) return <Shell section="login"><div className="vn-pc-transition"><p role="status" className="vn-muted">Returning to login…</p></div></Shell>;
  return <Shell section="login">
    <div className="vn-pc-transition">
      <section className="vn-auth-panel vn-pc-card" aria-labelledby="password-changed-title">
        <div className="vn-pc-success-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="27" height="27" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/></svg></div>
        <span className="vn-pc-kicker">ACCOUNT SECURITY</span>
        <h1 id="password-changed-title">Password changed<em>.</em></h1>
        <p className="vn-muted" role="status">Your password has been updated successfully. For your security, all existing sessions have been signed out.</p>
        <div className="vn-pc-next">
          <span>Redirecting to login in <strong aria-live="off">{seconds}s</strong></span>
          <div className="vn-pc-track" aria-hidden="true"><div style={{ width: `${seconds / REDIRECT_SECONDS * 100}%` }}/></div>
          <small>Use your new password to sign in again.</small>
        </div>
        <button className="vn-btn vn-primary" type="button" onClick={continueAfterPasswordChange}>Continue to login</button>
      </section>
    </div>
  </Shell>;
}
