"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { VaultScene as Scene } from "./VaultScene";
import "./showcase.css";

const features = [
  { id: "find-logins", label: "Search", title: "Find the right login.", body: "Search by website, username, or email. Open a match to see which account you used." },
  { id: "generate-passwords", label: "Generator", title: "Give each login its own password.", body: "Choose a length and the characters a site accepts. Generate a password in your browser and add it straight to the login you’re editing." },
  { id: "favorite-logins", label: "Favorites", title: "Keep everyday accounts close.", body: "Star the logins you use most. Open Favorites in the sidebar to see them together." },
] as const;

export function FeatureShowcase() {
  const section = useRef<HTMLElement>(null);
  const steps = useRef<(HTMLElement | null)[]>([]);
  const [active, setActive] = useState(0);

  useEffect(() => {
    const root = section.current;
    if (!root) return;
    let frame = 0;
    function update() {
      frame = 0;
      const midpoint = window.innerHeight / 2;
      let closest = 0;
      let distance = Infinity;
      steps.current.forEach((step, index) => {
        if (!step) return;
        const rect = step.getBoundingClientRect();
        const delta = Math.abs(rect.top + rect.height / 2 - midpoint);
        if (delta < distance) { closest = index; distance = delta; }
      });
      setActive(closest);
    }
    function schedule() {
      if (!frame) frame = window.requestAnimationFrame(update);
    }
    const observer = new IntersectionObserver(([entry]) => {
      if (entry.isIntersecting) {
        schedule();
        window.addEventListener("scroll", schedule, { passive: true });
        window.addEventListener("resize", schedule);
      } else {
        window.removeEventListener("scroll", schedule);
        window.removeEventListener("resize", schedule);
      }
    });
    observer.observe(root);
    return () => {
      observer.disconnect();
      window.cancelAnimationFrame(frame);
      window.removeEventListener("scroll", schedule);
      window.removeEventListener("resize", schedule);
    };
  }, []);

  return <section className="vf" id="features" ref={section} aria-labelledby="vf-heading">
    <header className="vf-heading"><h2 id="vf-heading">Inside the vault</h2>
      <nav aria-label="Explore vault features">{features.map(f => <a key={f.id} href={`#${f.id}`}>{f.label}</a>)}</nav>
    </header>
    <div className="vf-layout">
      <div className="vf-steps">{features.map((f, index) => (
        <article id={f.id} key={f.id} className="vf-step" ref={el => { steps.current[index] = el; }}>
          <div className="vf-copy"><h3>{f.title}</h3><p>{f.body}</p>
            {index === features.length - 1 && <Link className="vf-open" href="/vault">Open vault <span aria-hidden="true">↗</span></Link>}
          </div>
          <div className="vf-inline"><Scene index={index}/></div>
        </article>
      ))}</div>
      <div className="vf-pin" aria-hidden="true">
        <Scene key={active} index={active}/>
        <div className="vf-progress">{features.map((f,i) => <i key={f.id} data-current={i === active}/>)}</div>
      </div>
    </div>
  </section>;
}
