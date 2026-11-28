"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { AuthError, demoConfiguration, errorText } from "../../lib/auth-flow";
import "./security-configuration.css";

const fields = [
  ["otp_expiration_seconds", "Email code lifetime", 300],
  ["otp_resend_cooldown_seconds", "Wait between code requests", 60],
  ["otp_resend_window_seconds", "Code resend limit window", 900],
  ["lockout_tier1_seconds", "First account lockout", 15],
  ["lockout_tier2_seconds", "Second account lockout", 30],
  ["lockout_tier3_seconds", "Third account lockout", 60],
  ["ip_failure_window_seconds", "IP failure counting window", 600],
  ["ip_block_seconds", "IP block duration", 600],
  ["session_idle_seconds", "Session idle timeout", 900],
] as const;

type Timer = typeof fields[number][0];
type Timers = Record<Timer, number>;
type Snapshot = { available: boolean; enabled: boolean; timers: Timers; demo_timers: Timers; ip_failure_threshold: number; demo_ip_failure_threshold: number };
type Draft = Record<Timer, string>;

function draftFrom(get: (key: Timer, normal: number) => number): Draft {
  return Object.fromEntries(fields.map(([key, , normal]) => [key, String(get(key, normal))])) as Draft;
}
function validSeconds(n: unknown): n is number {
  return typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= 3600;
}
function seconds(input: string) {
  return /^\d+$/.test(input) ? Number(input) : NaN;
}
function snapshot(data: Snapshot | null): Snapshot {
  if (!data || typeof data.available !== "boolean" || typeof data.enabled !== "boolean" ||
      !Number.isInteger(data.ip_failure_threshold) || data.ip_failure_threshold < 3 || data.ip_failure_threshold > 10 ||
      !Number.isInteger(data.demo_ip_failure_threshold) || data.demo_ip_failure_threshold < 3 || data.demo_ip_failure_threshold > 10 ||
      !fields.every(([key]) => validSeconds(data.timers?.[key]) && validSeconds(data.demo_timers?.[key])))
    throw new Error("Incomplete configuration");
  return data;
}

export function SecurityConfiguration() {
  const [saved, setSaved] = useState<Snapshot | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [draft, setDraft] = useState<Draft>(() => draftFrom(() => 10));
  const [revision, setRevision] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const sending = useRef(false);

  function apply(value: Snapshot) {
    setSaved(value);
    setEnabled(value.enabled);
    setDraft(draftFrom(key => value.demo_timers[key]));
  }
  function failed(cause: unknown) {
    if (cause instanceof AuthError) {
      if (cause.status === 401) { window.location.replace("/login"); return; }
      if (cause.status === 403) setSaved(null);
      if (cause.status === 422) { setError("Check the timer values. " + cause.message); return; }
    }
    setError(errorText(cause));
  }
  useEffect(() => {
    let active = true;
    demoConfiguration().then(data => {
      if (active) apply(snapshot(data));
    }).catch(cause => { if (active) failed(cause); });
    return () => { active = false; };
  }, [revision]);

  const disabling = Boolean(saved?.enabled && !enabled);
  const edited = !!saved && (enabled !== saved.enabled || fields.some(([k]) => seconds(draft[k]) !== saved.demo_timers[k]));
  const valid = fields.every(([key]) => validSeconds(seconds(draft[key])));
  function change(values: Draft) { setDraft(values); setSuccess(""); setError(""); }
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!saved?.available || !edited || !valid || sending.current) return;
    sending.current = true; setBusy(true); setError(""); setSuccess("");
    try {
      // The PUT is a full replacement. Preserve the most recently saved profile
      // even if another administrator edited it while this form was open.
      const demo_timers = disabling ? snapshot(await demoConfiguration()).demo_timers
        : Object.fromEntries(fields.map(([k]) => [k, seconds(draft[k])]));
      apply(snapshot(await demoConfiguration({ enabled, demo_timers })));
      setSuccess("Security configuration saved.");
    } catch (cause) { failed(cause); }
    finally { sending.current = false; setBusy(false); }
  }

  return <section className="sc-page" aria-labelledby="sc-title">
    <h1 id="sc-title">Security Configuration</h1>
    {saved?.enabled && <p role="status" className="sc-warning"><strong>Demonstration mode is active.</strong> New security deadlines use the saved demonstration durations.</p>}
    {error && <p role="alert" className="sc-warning">{error}</p>}
    {!saved ? error ? <button className="vn-btn" onClick={() => { setError(""); setRevision(n => n + 1); }}>Retry loading configuration</button>
      : <p role="status">Loading configuration…</p> : <form onSubmit={submit} className="sc-card">
      <fieldset disabled={busy || !saved.available}>
        <label className="sc-toggle"><span>Demonstration mode</span>
          <span className="sc-switch">
          <input type="checkbox" role="switch" checked={enabled} onChange={e => {
            setEnabled(e.target.checked); setSuccess(""); setError("");
            if (!e.target.checked && saved.enabled) setDraft(draftFrom(k => saved.demo_timers[k]));
          }}/>
          <span className="sc-switch-track" aria-hidden="true"/>
          </span>
        </label>
        {!saved.available && <p role="status">Configuration changes are unavailable in this environment.</p>}
        <fieldset disabled={disabling}>
          <legend>Security timers</legend>
          <p className="sc-help">Active IP limit: <strong>{saved.ip_failure_threshold} failed attempts</strong>. Configured demo limit: {saved.demo_ip_failure_threshold}. Normal limit: 10.</p>
          {enabled && saved.demo_ip_failure_threshold !== 3 && <p className="sc-warning">For the three-attempt demonstration, set DEMO_IP_FAILURE_THRESHOLD=3 in backend/.env and restart the backend.</p>}
          <p className="vn-muted">Enter whole seconds from 1 to 3600. Current values reflect the saved configuration.</p>
          <div className="sc-presets">
            <button type="button" className="vn-btn vn-secondary" onClick={() => { setEnabled(true); change(draftFrom((key, normal) => key === "otp_resend_cooldown_seconds" ? 10 : normal)); }}>Test OTP resend (10s)</button>
            <button type="button" className="vn-btn vn-secondary" onClick={() => { setEnabled(true); change(draftFrom((key, normal) => key === "otp_resend_cooldown_seconds" || key === "ip_block_seconds" || key.startsWith("lockout_tier") ? 10 : normal)); }}>Test lockout (10s)</button>
            <button type="button" className="vn-btn vn-secondary" onClick={() => change(draftFrom((key, normal) => key === "ip_failure_window_seconds" ? normal : 10))}>Set short timers to 10s</button>
            <button type="button" className="vn-btn vn-secondary" onClick={() => change(draftFrom((_, normal) => normal))}>Restore defaults</button>
          </div>
          <p className="sc-help">Test OTP resend uses normal durations except for the 10-second resend cooldown. Test lockout keeps the IP counting window at 600s, the OTP lifetime at 300s and the session timeout at 900s. Save configuration to activate. The short-timers preset also preserves the 600s IP counting window. Restore defaults copies normal durations into the editable column.</p>
          <table><thead><tr><th scope="col">Timer</th><th scope="col">Normal</th><th scope="col">Current</th><th scope="col">Demo (s)</th></tr></thead>
            <tbody>{fields.map(([key, label, normal]) => <tr key={key}>
              <th scope="row"><label htmlFor={key}>{label}</label></th><td>{normal}s</td><td>{saved.timers[key]}s</td>
              <td><input type="number" id={key} required min={1} max={3600} step={1} value={draft[key]}
                aria-invalid={!validSeconds(seconds(draft[key]))} onChange={e => change({ ...draft, [key]: e.target.value })}/></td>
            </tr>)}</tbody>
          </table>
        </fieldset>
        {disabling && <p>Turning off demonstration mode keeps the saved demo durations.</p>}
        {!valid && <p role="status">Each timer needs a whole number between 1 and 3600.</p>}
        {enabled && saved.demo_ip_failure_threshold === 3 && seconds(draft.ip_failure_window_seconds) < 600 && <p className="sc-warning">Three-attempt mode enforces at least 600 seconds for the IP failure counting window, regardless of the saved value. The IP ban duration is separate.</p>}
        {enabled && saved.demo_ip_failure_threshold !== 3 && seconds(draft.ip_failure_window_seconds) < 60 && <p className="sc-warning">The IP failure counting window is very short. Failed attempts may expire while solving CAPTCHA.</p>}
        {enabled && seconds(draft.otp_expiration_seconds) <= seconds(draft.otp_resend_cooldown_seconds) &&
          <p className="sc-warning">The code expires before or just as resend becomes available. Login may need to restart.</p>}
        {enabled && seconds(draft.session_idle_seconds) <= 30 &&
          <p className="sc-warning">This short idle timeout can sign you out while you read or edit.</p>}
        <div className="sc-footer"><button className="vn-btn vn-primary" disabled={!edited || !valid || busy}>
          {busy ? "Saving…" : "Save configuration"}</button><span role="status">{success}</span></div>
      </fieldset>
    </form>}
  </section>;
}
