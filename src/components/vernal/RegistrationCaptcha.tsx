"use client";
import { useEffect, useRef, useState } from "react";

type CaptchaApi = { render: (el: HTMLElement, options: object) => number; reset: (id: number) => void };
declare global { interface Window { vernalCaptchaReady?: () => void; grecaptcha?: CaptchaApi } }
const sitekey = process.env.NEXT_PUBLIC_RECAPTCHA_SITE_KEY;

let loading: Promise<CaptchaApi> | null = null;
function loadCaptcha() {
  if (window.grecaptcha?.render) return Promise.resolve(window.grecaptcha);
  if (loading) return loading;
  loading = new Promise<CaptchaApi>((resolve, reject) => {
    const script = document.createElement("script");
    script.async = true;
    script.src = "https://www.google.com/recaptcha/api.js?render=explicit&onload=vernalCaptchaReady";
    const fail = () => {
      loading = null;
      script.remove();
      reject(new Error("The security check could not load. Reload to retry."));
    };
    window.vernalCaptchaReady = () => {
      if (window.grecaptcha?.render) resolve(window.grecaptcha);
      else fail();
    };
    script.onerror = fail;
    document.head.append(script);
  });
  return loading;
}

export function RegistrationCaptcha({ onToken }: { onToken: (value: string) => void }) {
  const box = useRef<HTMLDivElement>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!sitekey || !box.current) return;
    const container = document.createElement("div");
    box.current.append(container);
    let active = true;
    let reset: (() => void) | undefined;
    const update = (token: string) => { if (active) onToken(token); };
    loadCaptcha().then(api => {
      if (!active) return;
      const id = api.render(container, {
        sitekey, size: container.clientWidth < 305 ? "compact" : "normal",
        callback: update, "expired-callback": () => update(""),
        "error-callback": () => {
          if (active) { update(""); setError("The security check could not connect. Reload to retry."); }
        },
      });
      reset = () => api.reset(id);
    }).catch(() => { if (active) setError("The security check could not load. Reload to retry."); });
    return () => { active = false; reset?.(); container.remove(); };
  }, [onToken]);
  if (!sitekey) return <p role="alert">The registration security check is unavailable.</p>;
  return <><div ref={box} />{error && <small role="alert">{error}</small>}</>;
}
