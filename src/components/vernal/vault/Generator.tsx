"use client";

import { useState } from "react";
import { allGroups, generatePassword, maxLength, minLength, type CharacterGroup } from "../../../lib/password-generator";

function roll(length: number, groups: CharacterGroup[]) {
  try { return { value: generatePassword(length, groups), message: "" }; }
  catch { return { value: "", message: "Secure password generation is unavailable in this browser." }; }
}

export function Generator({ onUse }: { onUse?: (value: string) => void }) {
  const [length, setLength] = useState(20);
  const [groups, setGroups] = useState<CharacterGroup[]>(allGroups);
  const [result, setResult] = useState(() => roll(20, allGroups));

  function toggle(group: CharacterGroup) {
    const next = groups.includes(group) ? groups.filter(g => g !== group) : [...groups, group];
    if (!next.length) return;
    setGroups(next);
    setResult(roll(length, next));
  }

  async function copy() {
    const value = result.value;
    let message = "Password copied.";
    try { await navigator.clipboard.writeText(value); }
    catch { message = "Select the generated password and copy it manually."; }
    setResult(current => current.value === value ? { value, message } : current);
  }

  return <section className="vd-generator" aria-label="Password generator options">
    <label htmlFor="vd-generated">Generated password</label>
    <input id="vd-generated" className="vd-generated" readOnly value={result.value} spellCheck={false} onFocus={event => event.target.select()}/>
    <label className="vd-length-label" htmlFor="vd-length">Length <output htmlFor="vd-length">{length}</output></label>
    <input id="vd-length" type="range" min={minLength} max={maxLength} value={length}
      onChange={event => { const n = Number(event.target.value); setLength(n); setResult(roll(n, groups)); }}/>
    <fieldset><legend>Character types</legend>
      {allGroups.map(group => <label key={group}><input type="checkbox" checked={groups.includes(group)}
        disabled={groups.length === 1 && groups[0] === group} onChange={() => toggle(group)}/>{group}</label>)}
    </fieldset>
    <div className="vd-generator-actions">
      <button type="button" onClick={() => setResult(roll(length, groups))}>Regenerate</button>
      <button type="button" disabled={!result.value} onClick={copy}>Copy</button>
      {onUse && <button type="button" className="vd-primary" disabled={!result.value} onClick={() => onUse(result.value)}>Use password</button>}
    </div>
    <small role="status">{result.message}</small>
  </section>;
}
