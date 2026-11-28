"use client";

import type { VaultSession } from "../../lib/auth-flow";
import Link from "next/link";
import { createPortal } from "react-dom";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { usePreferences } from "./preferences";
import { AccountPanel } from "./vault/AccountPanel";
import { SettingsPanel } from "./vault/SettingsPanel";
import { Generator } from "./vault/Generator";
import { Icon, ServiceMark } from "./vault/Icons";
import { PrivateNote } from "./PrivateNote";
import { Dialog, Editor, Inspector } from "./vault/Panels";
import { changeEntry, dateLabel, initialEntries, newEntry, visibleEntries, webAddress, type View, type Entry, type Fields } from "./vault/model";
import "./vernal.css";
import "./vault/dashboard.css";
import "./vault/refinement.css";

const descriptions: Record<View, string> = {
  "My vault": "Manage your logins in one place.",
  "Shared vaults": "Browse logins marked as shared.",
  "Favorites": "Keep your important logins close at hand.",
  "Recent": "Find your recently updated logins.",
  "Trash": "Review or restore deleted logins.",
};

const navigation = [
  ["My vault", "vault"], ["Shared vaults", "shared"], ["Favorites", "star"], ["Recent", "recent"], ["Trash", "trash"],
] as const;

function currentDialog() { return document.querySelector<HTMLDialogElement>(".vd dialog[open]"); }
function subscribeDialogs(update: () => void) {
  const observer = new MutationObserver(update);
  observer.observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ["open"] });
  return () => observer.disconnect();
}

type SessionProps = {
  session: VaultSession; logout: () => void; stay: () => void;
  pending: boolean; warning: boolean; notice: string;
};

export function DemoVault({ session, logout, stay, pending, warning, notice }: SessionProps) {
  const [entries, setEntries] = useState(initialEntries);
  const [view, setView] = useState<View>("My vault");
  const [selected, setSelected] = useState<string | null>("github");
  const [checked, setChecked] = useState<string[]>([]);
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<"default" | "asc" | "desc">("default");
  const [dialog, setDialog] = useState<"add" | "edit" | "settings" | "account" | "generator" | "note" | null>(null);
  const modalHost = useSyncExternalStore(subscribeDialogs, currentDialog, () => null);
  const { preferences, save: savePreferences, appearance } = usePreferences();
  const [status, setStatus] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  const master = useRef<HTMLInputElement>(null);
  const rows = visibleEntries(entries, view, search, sort);
  const initials = session.username.slice(0, 2).toUpperCase();
  const activeCount = entries.filter(row => !row.deleted).length;
  const favoriteCount = entries.filter(row => !row.deleted && row.favorite).length;
  const item = rows.find(row => row.id === selected);
  const checkCount = rows.filter(row => checked.includes(row.id)).length;
  const allChecked = rows.length > 0 && checkCount === rows.length;

  useEffect(() => {
    if (master.current) master.current.indeterminate = checkCount > 0 && !allChecked;
  }, [checkCount, allChecked]);
  useEffect(() => {
    function shortcuts(event: KeyboardEvent) {
      if (event.key.toLowerCase() === "k" && (event.metaKey || event.ctrlKey) && !dialog) {
        event.preventDefault(); searchRef.current?.focus();
      }
    }
    window.addEventListener("keydown", shortcuts);
    return () => window.removeEventListener("keydown", shortcuts);
  }, [dialog]);
  useEffect(() => {
    if (!status) return;
    const timer = window.setTimeout(() => setStatus(""), 3200);
    return () => clearTimeout(timer);
  }, [status]);

  function navigate(next: View) {
    setView(next); setSearch(""); setChecked([]); setSort("default");
    setSelected(visibleEntries(entries, next, "", "default")[0]?.id ?? null);
  }
  function openEntry(id: string) {
    setSelected(id);
    if (window.matchMedia("(max-width: 899px)").matches) {
      requestAnimationFrame(() => document.getElementById("vd-detail")?.scrollIntoView({block: "start"}));
    }
  }
  function move(ids: string[], deleted: boolean) {
    const at = new Date().toISOString();
    setEntries(old => old.map(row => ids.includes(row.id) ? changeEntry(row, {deleted}, deleted ? "Moved to Trash" : "Login restored", at) : row));
    setChecked([]); setStatus(deleted ? "Moved to Trash." : "Restored to My vault.");
    if (selected && ids.includes(selected)) setSelected(rows.find(row => !ids.includes(row.id))?.id ?? null);
  }
  function save(fields: Fields) {
    const at = new Date().toISOString();
    if (dialog === "edit" && item) {
      setEntries(old => old.map(row => row.id === item.id ? changeEntry(row, fields, "Login edited", at) : row));
      setStatus("Login updated.");
    } else {
      const entry = newEntry(crypto.randomUUID(), fields, at);
      setEntries(old => [entry, ...old]); navigate("My vault"); setSelected(entry.id); setStatus("Login added.");
    }
    setDialog(null);
  }
  async function copy(value: string, label: string) {
    try { await navigator.clipboard.writeText(value); setStatus(label+" copied."); }
    catch { setStatus("Clipboard access is unavailable."); }
  }
  function favorite(row: Entry) {
    const at = new Date().toISOString();
    setEntries(old => old.map(e => e.id === row.id ? changeEntry(e, { favorite: !e.favorite }, e.favorite ? "Removed from favorites" : "Added to favorites", at) : e));
  }

  const sessionNotice = <div role="status" className="vd-status" data-session-control>
    {warning && <>Your session is about to expire.{" "}
      <button className="vd-primary" disabled={pending} onClick={stay}>Stay signed in</button>{" "}</>}
    {notice}
  </div>;

  return <div className="vn vd" data-inspect={Boolean(item)} data-compact={preferences.compact} data-theme={appearance} data-reduce-motion={preferences.reduceMotion}>
    <div className="vn-ambient" aria-hidden="true"/><a className="vn-skip" href="#vd-main">Skip to vault</a>
    <aside className="vd-rail">
      <Link href="/vault" className="vn-brand" aria-label="Vernal — return to My vault" onClick={event => {
        if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault(); navigate("My vault");
      }}><span className="vd-brand-mark"><Icon name="vault"/></span>vernal<span className="vd-brand-dot">.</span></Link>
      <div className="vd-nav-label">WORKSPACE</div>
      <nav aria-label="Vault navigation">{navigation.map(([label, icon]) => <button key={label} aria-current={view === label ? "page" : undefined} onClick={() => navigate(label)}><Icon name={icon}/><span>{label}</span>{(label === "My vault" || label === "Favorites") && <span className="vd-nav-count">{label === "My vault" ? activeCount : favoriteCount}</span>}</button>)}</nav>
      <div className="vd-rail-footer">
        <button aria-label="Private note" aria-haspopup="dialog" onClick={() => setDialog("note")}><Icon name="edit"/>Private note</button>
        <button className="vd-settings-trigger" aria-label="Settings" aria-haspopup="dialog" aria-expanded={dialog === "settings"} onClick={() => setDialog("settings")}><Icon name="settings"/>Settings<span aria-hidden="true" className="vs-chevron">›</span></button>
        <button className="vd-account" aria-label="Account" aria-haspopup="dialog" onClick={() => setDialog("account")}><span className="vd-avatar" aria-hidden="true">{initials}</span><span className="vd-account-name"><strong>{session.username}</strong><small>{session.role === "admin" ? "Administrator" : "Personal account"}</small></span><span className="vd-profile-arrow"><Icon name="chevrons"/></span></button>
      </div>
    </aside>
    <main id="vd-main" className="vd-main" tabIndex={-1}>
      <div className="vd-page-heading">
        <div><div className="vd-eyebrow"><Icon name="vault"/> YOUR WORKSPACE</div><h1>{view}</h1><p>{descriptions[view]}</p></div>
        <span className="vd-preview-label"><span/>Demo vault</span>
      </div>
      <div className="vd-toolbar">
        <div className="vd-search"><Icon name="search"/><input type="search" ref={searchRef} aria-label="Search logins" placeholder="Search logins, usernames, or URLs…" value={search} onChange={e => {setSearch(e.target.value); setChecked([]);}}/><kbd>Ctrl K</kbd></div>
        <div className="vd-toolbar-actions">
          <button type="button" className="vd-open-generator" aria-haspopup="dialog" onClick={() => setDialog("generator")}>
            <Icon name="key"/>Generate password
          </button>
          <button className="vd-primary" onClick={() => setDialog("add")}><Icon name="plus"/>Add login</button>
        </div>
      </div>
      <div className="vd-list-heading"><div><h2>{view === "Trash" ? "Deleted logins" : "Logins"}</h2><span>{rows.length} {rows.length === 1 ? "item" : "items"}</span></div><span className="vd-list-sort"><Icon name="layout"/> List view</span></div>
      {checkCount > 0 && <div className="vd-bulk-actions">
        <button onClick={() => move(rows.filter(row => checked.includes(row.id)).map(row => row.id), view !== "Trash")}>{view === "Trash" ? "Restore" : "Move to Trash"} ({checkCount})</button>
      </div>}
      {rows.length ? <div className="vd-table-shell"><table className="vd-table"><thead><tr>
        <th><input ref={master} type="checkbox" aria-label="Select all visible logins" checked={allChecked} onChange={() => setChecked(allChecked ? [] : rows.map(row => row.id))}/></th>
        <th aria-sort={sort === "asc" ? "ascending" : sort === "desc" ? "descending" : "none"}><button onClick={() => setSort(sort === "asc" ? "desc" : "asc")}>Name {sort === "desc" ? "↓" : sort === "asc" ? "↑" : "↕"}</button></th><th>Username</th><th>URL</th><th>Last updated</th>
      </tr></thead><tbody>{rows.map(row => <tr key={row.id} data-selected={item?.id === row.id} onClick={() => openEntry(row.id)}>
        <td onClick={e => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${row.name}`} checked={checked.includes(row.id)} onChange={() => setChecked(old => old.includes(row.id) ? old.filter(id => id !== row.id) : [...old, row.id])}/></td>
        <td><button className="vd-entry" onClick={e => {e.stopPropagation(); openEntry(row.id);}} aria-label={`Open ${row.name} details`}><ServiceMark name={row.name} url={row.url}/><span className="vd-entry-name">{row.name}</span>{row.favorite && <span className="vd-row-star" aria-hidden="true" title="Favorite"><Icon name="star"/></span>}</button></td>
        <td title={preferences.maskUsernames ? undefined : row.username}>{preferences.maskUsernames && row.username ? "••••••" : row.username || "—"}</td><td title={row.url}>{webAddress(row.url)?.hostname || "—"}</td><td>{dateLabel(row.updated)}</td>
      </tr>)}</tbody></table></div> : <div className="vd-empty"><Icon name={navigation.find(([label]) => label === view)?.[1] || "vault"}/><h2>{search.trim() ? "No matching logins" : view === "Shared vaults" ? "No shared vaults yet" : view === "Trash" ? "Trash is empty" : view === "Favorites" ? "No favorites yet" : "No logins yet"}</h2>
        {search.trim() ? <button onClick={() => setSearch("")}>Clear search</button> : view === "Favorites" ? <p>Star a login in its details to find it here.</p> : null}</div>}
      <p className="vd-demo-notice"><Icon name="info"/> Login entries are demonstration data and changes are not saved after reload. Do not enter real credentials.</p>
    </main>
    {item && <Inspector key={view + item.id} item={item} close={() => {setSelected(null); searchRef.current?.focus();}} edit={() => setDialog("edit")} favorite={() => favorite(item)} trash={() => move([item.id], !item.deleted)} copy={copy}/>}
    {(dialog === "add" || dialog === "edit") && <Editor entry={dialog === "edit" ? item : undefined} save={save} close={() => setDialog(null)}/>}
    {dialog === "note" && <Dialog title="Private note" close={() => setDialog(null)}><PrivateNote/></Dialog>}
    {dialog === "generator" && <Dialog title="Password generator" close={() => setDialog(null)}><Generator /></Dialog>}
    {dialog === "account" && <AccountPanel session={session} pending={pending} logout={logout} close={() => setDialog(null)}/>}
    {dialog === "settings" && <SettingsPanel preferences={preferences} save={savePreferences} close={() => setDialog(null)}/>}
    {warning || notice ? (modalHost && dialog ? createPortal(sessionNotice, modalHost) : sessionNotice)
      : <div role="status" className="vd-status">{status}</div>}
  </div>;
}
