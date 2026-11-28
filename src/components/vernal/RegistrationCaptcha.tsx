"use client";

import { useEffect, useRef, useState } from "react";

type Action = "registration_availability" | "registration" | "registration_resend" | "login" | "login_resend" | "password_reset" | "password_reset_resend";
type Options = {
  sitekey: string;
  action: Action;
  size: "flexible" | "compact";
  callback: (token: string) => void;
  "expired-callback": () => void;
  "timeout-callback": () => void;
  "error-callback": () => boolean;
  "refresh-expired": "auto";
  "refresh-timeout": "auto";
  "response-field": false;
  retry: "never";
};

type Turnstile = {
  render: (container: HTMLElement, options: Options) => string;
  remove: (widgetId: string) => void;
};

declare global {
  interface Window { turnstile?: Turnstile; vernalTurnstileReady?: () => void }
}

const sitekey = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY?.trim();
let loading: Promise<Turnstile> | undefined;

function loadTurnstile(): Promise<Turnstile> {
  if (loading) return loading;
  if (window.turnstile?.render) return Promise.resolve(window.turnstile);
  loading = new Promise<Turnstile>((resolve, reject) => {
    const script = document.createElement("script");
    function fail() {
      clearTimeout(timeout);
      delete window.vernalTurnstileReady;
      script.remove();
      loading = undefined;
      reject(new Error("The security check could not load."));
    }
    const timeout = window.setTimeout(fail, 20000);
    window.vernalTurnstileReady = () => {
      if (!window.turnstile?.render) { fail(); return; }
      clearTimeout(timeout);
      delete window.vernalTurnstileReady;
      resolve(window.turnstile);
    };
    script.async = true;
    script.onerror = fail;
    script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=vernalTurnstileReady";
    document.head.append(script);
  });
  return loading;
}

export function RegistrationCaptcha({ action, onToken }: { action: Action; onToken: (value: string) => void }) {
  const box = useRef<HTMLDivElement>(null);
  const [generation, setGeneration] = useState(0);
  const [error, setError] = useState("");

  useEffect(() => {
    onToken("");
    const container = box.current;
    if (!container || !sitekey) return;
    const publicKey = sitekey;
    let active = true;
    let failed = false;
    let cleanup: (() => void) | undefined;
    function invalidate() { if (active) onToken(""); }
    function showFailure() {
      if (!active) return;
      failed = true;
      invalidate();
      setError("The security check could not be completed.");
    }
    loadTurnstile().then(api => {
      if (!active) return;
      const id = api.render(container, {
        sitekey: publicKey, action, size: container.clientWidth < 300 ? "compact" : "flexible",
        callback: token => { if (active && !failed) onToken(token); },
        "expired-callback": invalidate, "timeout-callback": invalidate,
        "refresh-expired": "auto", "refresh-timeout": "auto", "response-field": false,
        retry: "never", "error-callback": () => { showFailure(); return true; },
      });
      cleanup = () => api.remove(id);
    }).catch(showFailure);
    return () => { active = false; cleanup?.(); };
  }, [action, generation, onToken]);

  if (!sitekey) return <p className="vn-feedback" role="alert">The security check is unavailable.</p>;
  return <><div ref={box} />{error && <div><div className="vn-feedback" role="alert">{error}</div>{" "}
    <button className="vn-resend" type="button" onClick={() => {
      onToken(""); setError(""); setGeneration(n => n + 1);
    }}>Retry security check</button></div>}</>;
}
