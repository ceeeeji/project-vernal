import type { ReactNode } from "react";

const paths: Record<string, ReactNode> = {
  vault: <><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/></>,
  shared: <><circle cx="9" cy="8" r="3"/><path d="M2 20v-2a6 6 0 0 1 12 0v2m2-15a3 3 0 0 1 0 6m1 3a5 5 0 0 1 5 5"/></>,
  star: <path d="m12 3 2.8 5.7 6.3.9-4.5 4.4 1.1 6.2-5.7-3-5.7 3 1.1-6.2L3 9.6l6.2-.9Z"/>,
  recent: <><circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 2"/></>,
  trash: <><path d="M3 6h18m-14 0 1 15h8l1-15M9 6V3h6v3m-4 4v7m3-7v7"/></>,
  key: <><circle cx="8" cy="9" r="5"/><path d="m12 12 8 8 2-2-2-2-2 1-1-2"/></>,
  account: <><circle cx="12" cy="8" r="3.5"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/></>,
  settings: <><path d="m9.8 3 .6-1h3.2l.6 2.2 1.7 1 2.1-.6 1.6 2.8-1.5 1.6v2l1.5 1.7-1.6 2.8-2.1-.6-1.7 1-.6 2.2h-3.2L9.8 18l-1.7-1-2.1.6-1.6-2.8 1.5-1.7v-2L4.4 9.5 6 6.7l2.1.6 1.7-1Z" transform="translate(0 1)"/><circle cx="12" cy="12" r="3"/></>,
  appearance: <><circle cx="12" cy="12" r="8"/><path fill="currentColor" stroke="none" d="M12 4a8 8 0 0 0 0 16Z"/></>,
  layout: <><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M9 9v11"/></>,
  search: <><circle cx="10.5" cy="10.5" r="7"/><path d="m16 16 5 5"/></>,
  plus: <path d="M12 5v14M5 12h14"/>, close: <path d="m6 6 12 12M18 6 6 18"/>,
  copy: <><rect x="8" y="8" width="12" height="13" rx="2"/><path d="M16 8V3H3v13h5"/></>,
  edit: <><path d="m4 16 11-11 4 4L8 20l-5 1zm9-9 4 4"/></>,
  external: <><path d="M13 3h8v8m0-8L10 14M10 5H4v15h15v-6"/></>,
  eye: <><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="2.5"/></>,
  hidden: <><path d="m3 3 18 18M10 5c5-1 10 4 12 7l-3 4M6 7l-4 5c4 7 10 9 15 5"/></>,
  chevrons: <path d="m8 9 4-4 4 4m-8 6 4 4 4-4"/>,
  chevron: <path d="m9 18 6-6-6-6"/>,
  shield: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/></>,
  logout: <><path d="M10 17l5-5-5-5m5 5H3m11-9h6v18h-6"/></>,
  info: <><circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-8h.01"/></>,
  activity: <path d="M3 12h4l3-7 4 14 3-7h4"/>,
  restore: <><path d="M3 5v6h6m-6 0a9 9 0 1 1 2 8"/></>,
};
export function Icon({ name }: { name: string }) {
  return <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round">{paths[name]}</svg>;
}
export function ServiceMark({ name, url }: { name: string; url: string }) {
  let host = "";
  try { host = new URL(url).hostname.replace(/^www\./, ""); } catch { /* An entry may omit its website. */ }
  if (host === "github.com") return <span className="vd-mark vd-gh" aria-hidden="true"><svg width="23" height="23" viewBox="0 0 24 24" fill="currentColor"><path d="M12 .7a11.5 11.5 0 0 0-3.6 22.4c.6.1.8-.2.8-.6v-2.2c-3.2.7-3.9-1.4-3.9-1.4-.5-1.3-1.3-1.6-1.3-1.6-1.1-.8.1-.8.1-.8 1.2.1 1.8 1.2 1.8 1.2 1 1.8 2.7 1.3 3.4 1 .1-.8.4-1.3.7-1.6-2.6-.3-5.3-1.3-5.3-5.7 0-1.3.4-2.3 1.2-3.1-.1-.3-.5-1.5.1-3.1 0 0 1-.3 3.2 1.2a11 11 0 0 1 5.8 0c2.2-1.5 3.2-1.2 3.2-1.2.6 1.6.2 2.8.1 3.1.8.8 1.2 1.8 1.2 3.1 0 4.4-2.7 5.4-5.3 5.7.4.4.8 1.1.8 2.2v3.2c0 .4.2.7.8.6A11.5 11.5 0 0 0 12 .7Z"/></svg></span>;
  if (host === "figma.com") return <span className="vd-mark" aria-hidden="true"><svg width="17" height="26" viewBox="0 0 20 30"><path fill="#f66153" d="M5 0h5v10H5A5 5 0 0 1 5 0"/><path fill="#ffa099" d="M10 0h5a5 5 0 0 1 0 10h-5"/><path fill="#a46cff" d="M5 10h5v10H5a5 5 0 0 1 0-10"/><circle cx="15" cy="15" r="5" fill="#27b5fc"/><path fill="#16cc94" d="M5 20h5v5a5 5 0 1 1-5-5"/></svg></span>;
  if (host === "linear.app") return <span className="vd-mark" aria-hidden="true"><i className="vd-linear"/></span>;
  return <span className="vd-mark vd-initial" aria-hidden="true">{name.slice(0, 2).toUpperCase()}</span>;
}
