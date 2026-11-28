"use client";

import { useEffect, useRef, useState, type ReactNode, type FormEvent } from "react";
import { Generator } from "./Generator";
import { Icon, ServiceMark } from "./Icons";
import { dateLabel, webAddress, type Fields, type Entry } from "./model";

export function Dialog({ title, close, children, className = "" }: { title: string; className?: string; close: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);
  return <dialog className={`vd-dialog ${className}`} ref={ref} aria-labelledby="vd-dialog-title" onCancel={event => { event.preventDefault(); close(); }}>
    <header><h2 id="vd-dialog-title">{title}</h2><button aria-label="Close dialog" onClick={close}><Icon name="close"/></button></header>
    {children}
  </dialog>;
}

export function Editor({ entry, save, close }: { entry?: Entry; save: (fields: Fields) => void; close: () => void }) {
  const [error, setError] = useState("");
  const [visible, setVisible] = useState(false);
  const [password, setPassword] = useState(entry?.password ?? "");
  const [generating, setGenerating] = useState(false);
  const passwordInput = useRef<HTMLInputElement>(null);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const text = (key: string) => String(data.get(key) ?? "");
    const name = text("name").trim();
    if (!name) { setError("Enter a name for this login."); return; }
    const url = text("url").trim();
    if (url && !webAddress(url)) { setError("Enter a website starting with https:// or http://."); return; }
    save({ name, username: text("username").trim(), password: text("password"), url, notes: text("notes").trim() });
  }
  return <Dialog title={entry ? "Edit login" : "Add login"} close={close}>
    <form onSubmit={submit} autoComplete="off">
      <label>Name<input name="name" required maxLength={100} defaultValue={entry?.name} autoFocus/></label>
      <label>Username<input name="username" defaultValue={entry?.username}/></label>
      <label htmlFor="vd-new-password">Password</label>
      <div className="vd-editor-pass"><input id="vd-new-password" name="password" type={visible ? "text" : "password"} autoComplete="new-password" ref={passwordInput} value={password} onChange={event => setPassword(event.target.value)}/>
        <button type="button" aria-label={visible ? "Hide password" : "Show password"} onClick={() => setVisible(!visible)}><Icon name={visible ? "hidden" : "eye"}/></button>
      </div>
      <button className="vd-gen-trigger" type="button" aria-expanded={generating} onClick={() => setGenerating(!generating)}>{generating ? "Close generator" : "Generate password"}</button>
      {generating && <Generator onUse={value => { setPassword(value); setGenerating(false); passwordInput.current?.focus(); }}/>}
      <label>Website<input name="url" type="url" placeholder="https://" defaultValue={entry?.url}/></label>
      <label>Notes<textarea name="notes" rows={2} defaultValue={entry?.notes}/></label>
      {error && <p role="alert">{error}</p>}
      <footer><button type="button" onClick={close}>Cancel</button><button className="vd-primary">{entry ? "Save changes" : "Add login"}</button></footer>
    </form>
  </Dialog>;
}

export function Inspector({ item, close, edit, favorite, trash, copy }: {
  item: Entry; close: () => void; edit: () => void; favorite: () => void; trash: () => void; copy: (value: string, label: string) => void;
}) {
  const [history, setHistory] = useState(false);
  const [revealed, setRevealed] = useState(false);
  const address = webAddress(item.url);
  return <aside className="vd-inspector" aria-label="Login details" id="vd-detail">
    <div className="vd-inspect-tools"><span className="vd-inspect-label">LOGIN DETAILS</span>
      {!item.deleted && <button aria-label={item.favorite ? "Remove from favorites" : "Add to favorites"} className={item.favorite ? "vd-fav" : ""} onClick={favorite}><Icon name="star"/></button>}
      <button aria-label="Close details" onClick={close}><Icon name="close"/></button>
    </div>
    <div className="vd-identity"><ServiceMark name={item.name} url={item.url}/><div><h2>{item.name}</h2><small>Login</small></div></div>
    <div className="vd-tabs" aria-label="Entry information"><button aria-pressed={!history} onClick={() => setHistory(false)}>Details</button><button aria-pressed={history} onClick={() => setHistory(true)}>History</button></div>
    <div className="vd-inspect-content">{history ? <ol className="vd-history">{item.history.map((event, i) => <li key={event.at+i}><strong>{event.action}</strong><small>{dateLabel(event.at)}</small></li>)}</ol> :
      <dl className="vd-fields">
        <dt>Name</dt><dd>{item.name}</dd>
        <dt>Username</dt><dd><span>{item.username || "—"}</span>{item.username && <button aria-label="Copy username" onClick={() => copy(item.username, "Username")}><Icon name="copy"/></button>}</dd>
        <dt>Password</dt><dd><span>{item.password ? revealed ? item.password : "••••••••••••" : "—"}</span>{item.password && <><button aria-label={revealed ? "Hide password" : "Show password"} onClick={() => setRevealed(!revealed)}><Icon name={revealed ? "hidden" : "eye"}/></button><button aria-label="Copy password" onClick={() => copy(item.password, "Password")}><Icon name="copy"/></button></>}</dd>
        <dt>URL</dt><dd><span>{item.url || "—"}</span>{address && <a href={address.href} target="_blank" rel="noopener noreferrer" aria-label={`Open ${address.hostname}`}><Icon name="external"/></a>}</dd>
        <dt>Notes</dt><dd className="vd-notes">{item.notes || "—"}</dd>
      </dl>}
    <div className="vd-updated">Last updated <time dateTime={item.updated}>{dateLabel(item.updated)}</time></div>
    </div>
    <footer className="vd-inspect-actions">
      {!item.deleted && <><button className="vd-edit-action" onClick={edit}><Icon name="edit"/>Edit</button><button disabled={!item.password} onClick={() => copy(item.password, "Password")}><Icon name="copy"/>Copy password</button></>}
      <button className={item.deleted ? "" : "vd-danger"} onClick={trash}><Icon name={item.deleted ? "restore" : "trash"}/>{item.deleted ? "Restore login" : "Delete"}</button>
    </footer>
  </aside>;
}
