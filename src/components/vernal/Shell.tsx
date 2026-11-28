"use client";

import Link from "next/link";
import { useEffect, useState, type ReactNode } from "react";
import { currentSession } from "../../lib/auth-flow";
import { usePreferences } from "./preferences";
import "./vernal.css";
import "./otp-field.css";

type Section = "admin" | "home" | "login" | "register" | "vault" | "verify" | "recovery";

// Public pages may be opened while an account is signed in. Resolve the logo
// destination from a passive server check, never from a browser login flag.
// Protected admin pages already have a verified session from VaultSessionGate.
function useHeaderSession(authenticated: boolean) {
  const [active, setActive] = useState(false);
  useEffect(() => {
    if (authenticated) return;
    let disposed = false;
    let sequence = 0;
    let expiry: ReturnType<typeof setTimeout> | undefined;
    async function check() {
      const id = ++sequence;
      clearTimeout(expiry);
      try {
        const session = await currentSession();
        if (disposed || id !== sequence) return;
        const remaining = Date.parse(session.idle_expires_at) - Date.now();
        setActive(remaining > 0);
        if (remaining > 0) expiry = setTimeout(() => { void check(); }, Math.min(remaining, 2_147_483_647));
      } catch {
        if (!disposed && id === sequence) setActive(false);
      }
    }
    function visibility() { if (document.visibilityState === "visible") void check(); }
    function restore() { void check(); }
    const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("vernal.session") : null;
    if (channel) channel.onmessage = restore;
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("pageshow", restore);
    void check();
    return () => {
      disposed = true;
      clearTimeout(expiry);
      channel?.close();
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("pageshow", restore);
    };
  }, [authenticated]);
  return authenticated || active;
}

export function Shell({ section, children, authenticated = false }: { section: Section; children: ReactNode; authenticated?: boolean }) {
  const { preferences, appearance, save } = usePreferences();
  const signedIn = useHeaderSession(authenticated);
  const nextTheme = appearance === "dark" ? "light" : "dark";
  const themeLabel = `Switch to ${nextTheme} mode`;
  return (
    <div className="vn" data-theme={appearance} data-reduce-motion={preferences.reduceMotion}>
      <div className="vn-ambient" aria-hidden="true" />
      <a href="#vn-main" className="vn-skip">Skip to content</a>
      <header className="vn-head">
        <div className="vn-wrap vn-bar">
          <Link className="vn-brand" href={signedIn ? "/vault" : "/"} aria-label={signedIn ? "Vernal — return to vault" : "Vernal home"} aria-current={!signedIn && section === "home" ? "page" : undefined}>vernal</Link>
          <nav aria-label="Main navigation">
            <button type="button" className="vn-theme-toggle" aria-label={themeLabel} title={themeLabel} onClick={() => save({ theme: nextTheme })}>
              <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                {nextTheme === "light" ? <><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4m0-14.2-1.4 1.4M6.3 17.7l-1.4 1.4"/></> : <path d="M20.9 13.3A9 9 0 0 1 10.7 3.1a9 9 0 1 0 10.2 10.2Z"/>}
              </svg>
            </button>
            {section !== "admin" && <><Link href="/login" aria-current={section === "login" ? "page" : undefined}>Log in</Link>
            <Link className="vn-nav-cta" href="/register" aria-current={section === "register" ? "page" : undefined}>Create account</Link></>}
          </nav>
        </div>
      </header>
      <main id="vn-main" className="vn-wrap" tabIndex={-1}>{children}</main>
      {section === "home" && (
        <footer className="vn-wrap vn-credit">
          <small>Made by <strong>Cee Jay P. Tomoling</strong> · 2026</small>
        </footer>
      )}
    </div>
  );
}
