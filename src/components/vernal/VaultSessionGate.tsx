"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { AuthError, currentSession, errorText, notifySessionChange, postAuth, sessionFrom, type VaultSession } from "../../lib/auth-flow";
import { DemoVault } from "./DemoVault";

import { SecurityMonitoring } from "./SecurityMonitoring";
import { SecurityConfiguration } from "./SecurityConfiguration";
import { Shell } from "./Shell";
import { resetThemeAfterSignOut } from "./preferences";
import Link from "next/link";

export function VaultSessionGate({ admin = false, monitoring = false }: { admin?: boolean; monitoring?: boolean }) {
  const [session, setSession] = useState<VaultSession | null>(null);
  const [notice, setNotice] = useState("");
  const [warning, setWarning] = useState(false);
  const [pending, setPending] = useState(false);
  const latest = useRef<VaultSession | null>(null);
  const version = useRef(0);
  const mounted = useRef(false);
  const writing = useRef(false);
  // Derive the UI schedule once per new absolute deadline. Passive reads of the
  // same deadline must not move the warning closer and closer to expiration.
  const timing = useRef({ deadline: 0, warningMs: 0, throttleMs: 0 });
  const lastTouch = useRef(0);
  const retryAt = useRef(0);

  const show = useCallback((value: VaultSession | null) => {
    const deadline = value ? Date.parse(value.idle_expires_at) : 0;
    if (value && deadline !== timing.current.deadline) {
      const remaining = Math.max(0, deadline - Date.now());
      timing.current = { deadline, warningMs: Math.min(60_000, remaining / 3),
        throttleMs: Math.min(30_000, remaining / 4) };
    }
    latest.current = value;
    setSession(value);
    setWarning(!!value && Date.parse(value.idle_expires_at) - Date.now() <= timing.current.warningMs);
  }, []);

  const leave = useCallback(() => {
    ++version.current;
    show(null);
    resetThemeAfterSignOut();
    window.location.replace("/login");
  }, [show]);

  const check = useCallback(async () => {
    const id = ++version.current;
    if (Date.now() < retryAt.current) return;
    try {
      const result = await currentSession();
      if (!mounted.current || id !== version.current) return;
      if (Date.parse(result.idle_expires_at) <= Date.now()) return leave();
      setNotice("");
      show(result);
    } catch (error) {
      if (!mounted.current || id !== version.current) return;
      if (error instanceof AuthError && error.status === 401) return leave();
      if (error instanceof AuthError && error.status === 429) retryAt.current = error.retryAt;
      show(null); setNotice(errorText(error));
    }
  }, [leave, show]);

  const recheck = useCallback(() => { show(null); return check(); }, [show, check]);

  const write = useCallback(async (action: "session/activity" | "logout", explicit: boolean) => {
    const at = Date.now();
    if (!latest.current || writing.current || at < retryAt.current) return;
    if (Date.parse(latest.current.idle_expires_at) <= at) { void recheck(); return; }
    if (action === "session/activity" && !explicit && at - lastTouch.current < timing.current.throttleMs) return;
    if (action === "session/activity") lastTouch.current = at;
    writing.current = true; setPending(true);
    const id = ++version.current;
    try {
      const result = await postAuth(action);
      if (action === "logout") {
        resetThemeAfterSignOut();
        notifySessionChange();
      }
      if (!mounted.current) return;
      if (action === "logout") return leave();
      if (version.current !== id) { void check(); return; }
      show(sessionFrom(result)); setNotice("");
    } catch (error) {
      if (!mounted.current || version.current !== id) return;
      if (error instanceof AuthError && error.status === 401) return leave();
      if (error instanceof AuthError && error.status === 429) retryAt.current = error.retryAt;
      setNotice(errorText(error));
    } finally {
      writing.current = false;
      if (mounted.current) setPending(false);
    }
  }, [check, recheck, leave, show]);

  useEffect(() => {
    mounted.current = true;
    const initialCheck = window.setTimeout(check, 0);
    const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("vernal.session") : null;
    if (channel) channel.onmessage = () => { void recheck(); };
    function visibility() {
      if (document.visibilityState === "visible") {
        const value = latest.current;
        if (!value || Date.parse(value.idle_expires_at) <= Date.now()) void recheck();
        else void check();
      }
    }
    function restore(e: PageTransitionEvent) { if (e.persisted) void recheck(); }
    function hide() { ++version.current; show(null); }
    function intentional(e: Event) {
      if (!e.isTrusted || document.visibilityState !== "visible" ||
          (e.target instanceof Element && e.target.closest("[data-session-control]"))) return;
      if (e instanceof KeyboardEvent && (e.repeat || ["Shift","Control","Meta","Alt"].includes(e.key))) return;
      void write("session/activity", false);
    }
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("pageshow", restore);
    window.addEventListener("pagehide", hide);
    window.addEventListener("pointerdown", intentional);
    window.addEventListener("keydown", intentional);
    return () => {
      mounted.current = false; window.clearTimeout(initialCheck); channel?.close();
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("pageshow", restore);
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pointerdown", intentional);
      window.removeEventListener("keydown", intentional);
    };
  }, [check, recheck, show, write]);

  useEffect(() => {
    if (!session) return;
    const left = Date.parse(session.idle_expires_at) - Date.now();
    const warn = window.setTimeout(() => setWarning(true), Math.max(0, left - timing.current.warningMs));
    // A different tab may have extended the session. Hide the vault while checking passively.
    const expire = window.setTimeout(() => void recheck(), Math.max(0, left));
    return () => { clearTimeout(warn); clearTimeout(expire); };
  }, [session, recheck]);

  if (!session) return <main className="vn"><div className="vn-wrap">
    <p role="status">{notice || "Checking your session…"}</p>
    {notice && <button className="vn-btn" onClick={() => void recheck()}>Retry</button>}
  </div></main>;
  if (admin && session.role !== "admin") return <Shell section="admin" authenticated>
    <section className="sc-page"><h1>Administrator access required</h1><Link className="vn-btn" href="/vault">Return to vault</Link></section>
  </Shell>;
  if (admin) return <Shell section="admin" authenticated>
    {monitoring ? <SecurityMonitoring key={session.username}/> : <SecurityConfiguration key={session.username} />}
    {(warning || notice) && <aside className="sc-session" role="status" data-session-control>
      {warning && <>Your session is about to expire. <button className="vn-btn vn-primary" disabled={pending}
        onClick={() => void write("session/activity", true)}>Stay signed in</button></>} {notice}
    </aside>}
  </Shell>;
  return <DemoVault key={session.username} session={session} logout={() => void write("logout", true)}
    pending={pending} warning={warning} notice={notice} stay={() => void write("session/activity", true)}/>;
}
