"use client";
import { useEffect, useState, useSyncExternalStore } from "react";
import { usePreferences } from "./preferences";
import { VaultScene } from "./VaultScene";
import "./auth-layout.css";

const slides = ["Find a saved login", "Generate a password", "Keep favorites close"];
const slideDuration = 5000;
const motionQuery = "(prefers-reduced-motion: reduce)";

function subscribeMotion(onChange: () => void) {
  const media = window.matchMedia(motionQuery);
  media.addEventListener("change", onChange);
  return () => media.removeEventListener("change", onChange);
}
function systemReducedMotion() { return window.matchMedia(motionQuery).matches; }
function serverReducedMotion() { return true; }

export function AuthTour() {
  const [slide, setSlide] = useState(0);
  const [hovered, setHovered] = useState(false);
  const [keyboardFocused, setKeyboardFocused] = useState(false);
  const { preferences } = usePreferences();
  const systemReduced = useSyncExternalStore(subscribeMotion, systemReducedMotion, serverReducedMotion);
  const reduced = preferences.reduceMotion || systemReduced;

  useEffect(() => {
    if (hovered || keyboardFocused || reduced) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) setSlide(i => (i + 1) % slides.length);
    }, slideDuration);
    return () => window.clearInterval(timer);
  }, [slide, hovered, keyboardFocused, reduced]);

  return <aside className="va-tour va-deck" aria-label="Vault features"
    onMouseEnter={() => setHovered(true)}
    onMouseLeave={() => setHovered(false)}
    onFocusCapture={event => setKeyboardFocused(event.target.matches(":focus-visible"))}
    onBlurCapture={event => {
      if (!event.currentTarget.contains(event.relatedTarget)) setKeyboardFocused(false);
    }}>
    <div className="va-scenes">{slides.map((title,i) => {
      const offset = (i - slide + slides.length) % slides.length;
      return <article key={title} aria-hidden={i !== slide} data-position={offset}>
        <h2>{title}</h2><VaultScene index={i}/>
      </article>;
    })}</div>
    <nav aria-label="Vault slideshow controls">{slides.map((title,i) =>
      <button key={title} type="button" aria-label={title} aria-pressed={slide === i}
        onClick={() => setSlide(i)}><span/></button>)}
    </nav>
  </aside>;
}
