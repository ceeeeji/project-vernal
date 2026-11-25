"use client";
import { useEffect, useState } from "react";
import { usePreferences } from "./preferences";
import { VaultScene } from "./VaultScene";
import "./auth-layout.css";

const slides = ["Find a saved login", "Generate a password", "Keep favorites close"];
export function AuthTour() {
  const [slide, setSlide] = useState(0);
  const [paused, setPaused] = useState(false);
  const [systemReduced, setSystemReduced] = useState(true);
  const { preferences } = usePreferences();
  const reduced = preferences.reduceMotion || systemReduced;
  useEffect(() => {
    const query = window.matchMedia("(prefers-reduced-motion: reduce)");
    const sync = () => setSystemReduced(query.matches);
    sync();
    query.addEventListener("change",sync);
    return () => query.removeEventListener("change",sync);
  }, []);
  useEffect(() => {
    if (paused || reduced) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) setSlide(i => (i + 1) % slides.length);
    }, 5200);
    return () => window.clearInterval(timer);
  }, [paused,reduced]);
  return <aside className="va-tour va-deck" aria-label="Vault features">
    <div className="va-scenes">{slides.map((title,i) => {
      const offset = (i - slide + slides.length) % slides.length;
      return <article key={title} aria-hidden={i !== slide} data-position={offset}>
        <h2>{title}</h2><VaultScene index={i}/>
      </article>;
    })}</div>
    <nav aria-label="Vault slideshow controls">{slides.map((title,i) =>
      <button key={title} type="button" aria-label={title} aria-pressed={slide === i}
        onClick={() => {setSlide(i);setPaused(true);}}><span/></button>)}
      {!reduced && <button type="button" className="va-play" onClick={() => setPaused(!paused)}>{paused ? "Play" : "Pause"}</button>}
    </nav>
  </aside>;
}
