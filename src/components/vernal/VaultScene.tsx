import { Mark, samples } from "./samples";
import "./showcase.css";

export function VaultScene({ index }: { index: number }) {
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

