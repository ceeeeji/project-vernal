"use client";

import { useState } from "react";
import type { Preferences, Theme } from "../preferences";
import { Icon } from "./Icons";
import { Dialog } from "./Panels";

const themes: { id: Theme; name: string }[] = [
  { id: "dark", name: "Dark" }, { id: "light", name: "Light" }, { id: "system", name: "System" },
];

function Switch({ title, hint, checked, toggle }: { title: string; hint: string; checked: boolean; toggle: (value: boolean) => void }) {
  return <label className="vs-switch-row">
    <span><strong>{title}</strong><small>{hint}</small></span>
    <input type="checkbox" role="switch" checked={checked} onChange={e => toggle(e.target.checked)}/>
  </label>;
}

export function SettingsPanel({ preferences, save, close }: {
  preferences: Preferences; save: (change: Partial<Preferences>) => void; close: () => void;
}) {
  const [section, setSection] = useState<"Appearance" | "Vault layout">("Appearance");
  return <Dialog title="Settings" className="vs-dialog" close={close}>
    <div className="vs-frame">
      <nav aria-label="Settings categories" className="vs-rail">
        {(["Appearance", "Vault layout"] as const).map(name => (
          <button key={name} type="button" aria-current={section === name ? "true" : undefined} onClick={() => setSection(name)}>
            <Icon name={name === "Appearance" ? "appearance" : "layout"}/>{name}
          </button>
        ))}
      </nav>
      <section className="vs-content" aria-labelledby="vs-section">
        <h3 id="vs-section">{section}</h3>
        {section === "Appearance" ? <>
          <fieldset className="vs-theme-field"><legend>Color theme</legend>
            <p>Choose a theme, or match your device with System.</p>
            <div className="vs-choices">{themes.map(theme => (
              <label className="vs-choice" key={theme.id}>
                <input type="radio" name="vernal-theme" value={theme.id} checked={preferences.theme === theme.id} onChange={() => save({ theme: theme.id })}/>
                <span className="vs-swatch" data-palette={theme.id} aria-hidden="true"><i/><b/><b/><b/></span>
                <span className="vs-choice-name">{theme.name}<i aria-hidden="true"/></span>
              </label>
            ))}</div>
          </fieldset>
          <Switch title="Reduce motion" hint="Keep the background still and turn off interface animations." checked={preferences.reduceMotion} toggle={reduceMotion => save({ reduceMotion })}/>
        </> : <>
          <Switch title="Compact rows" hint="Fit more logins in the vault list." checked={preferences.compact} toggle={compact => save({ compact })}/>
          <Switch title="Mask usernames in the list" hint="Open a login’s details to see its username." checked={preferences.maskUsernames} toggle={maskUsernames => save({ maskUsernames })}/>
        </>}
      </section>
    </div>
  </Dialog>;
}
