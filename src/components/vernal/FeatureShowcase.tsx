"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Mark, samples } from "./samples";
import "./showcase.css";

const features = [
  { id: "find-logins", label: "Search", title: "Find the right login.", body: "Search by website, username, or email. Open a match to see which account you used." },
  { id: "generate-passwords", label: "Generator", title: "Give each login its own password.", body: "Choose a length and the characters a site accepts. Generate a password in your browser and add it straight to the login you’re editing." },
  { id: "favorite-logins", label: "Favorites", title: "Keep everyday accounts close.", body: "Star the logins you use most. Open Favorites in the sidebar to see them together." },
] as const;

function Scene({ index }: { index: number }) {
  return <div className="vf-scene" data-scene={index} aria-hidden="true">
    <div className="vf-window">
      <div className="vf-caption"><b>vernal</b><span>{["My vault", "Add login", "My vault"][index]}</span></div>
      {index === 0 ? <div className="vf-window-body">
        <div className="vf-query"><i className="vf-lens"/>github.com</div>
        <div className="vf-record"><Mark tone="violet">GH</Mark><div><strong>GitHub</strong><small>github.com</small></div></div>
        <dl className="vf-fields"><dt>Username</dt><dd>{samples[0].username}</dd><dt>Password</dt><dd className="vf-mask">••••••••••••</dd></dl>
      </div> : index === 1 ? <div className="vf-window-body">
        <strong className="vf-card-title">Password generator</strong>
        <div className="vf-specimen">Aa<span>09</span><em>#&amp;</em></div>
        <div className="vf-meter-label"><span>Length</span><b>20 characters</b></div>
        <div className="vf-meter"><i/></div>
        <div className="vf-tags"><span>Uppercase</span><span>Lowercase</span><span>Numbers</span><span>Symbols</span></div>
      </div> : <div className="vf-window-body">
        <div className="vf-favorite-title"><span>★</span><strong className="vf-card-title">Favorites</strong></div>
        <div className="vf-record"><Mark tone="peach">Fi</Mark><div><strong>Figma</strong><small>figma.com</small></div><span className="vf-star">★</span></div>
        <dl className="vf-fields"><dt>Username</dt><dd>{samples[1].username}</dd><dt>Notes</dt><dd>Design workspace.</dd></dl>
      </div>}
    </div>
  </div>;
}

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
