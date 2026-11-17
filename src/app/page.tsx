import Link from "next/link";
import { FeatureShowcase } from "../components/vernal/FeatureShowcase";
import { Shell } from "../components/vernal/Shell";
import { Mark, samples } from "../components/vernal/samples";

export const metadata = { title: "vernal | Password manager" };

export default function Home() {
  return (
    <Shell section="home">
      <section className="vn-hero">
        <div className="vn-intro">
          <h1><span>One vault for</span><em>your logins.</em></h1>
          <p>Keep your accounts together and find the right login when you need it.</p>
          <div className="vn-actions">
            <Link className="vn-btn vn-primary" href="/register">Create account <span aria-hidden="true">↗</span></Link>
            <Link className="vn-btn vn-secondary" href="/login">Log in</Link>
          </div>
        </div>
        <div className="vn-stage">
          <div className="vn-glass" aria-hidden="true" />
          <div className="vn-preview">
            <h2>Personal vault</h2>
            {samples.map(item => (
              <div className="vn-mini" key={item.name}>
                <Mark tone={item.tone}>{item.mark}</Mark>
                <div><strong>{item.name}</strong><small>{item.website}</small></div>
                <span className="vn-dots" aria-hidden="true">••••••</span>
              </div>
            ))}
            <Link className="vn-preview-link" href="/vault">Open vault <span aria-hidden="true">→</span></Link>
          </div>
        </div>
      </section>
      <FeatureShowcase/>
    </Shell>
  );
}
