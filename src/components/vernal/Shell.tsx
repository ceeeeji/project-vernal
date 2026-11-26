"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { usePreferences } from "./preferences";
import "./vernal.css";

type Section = "admin" | "home" | "login" | "register" | "vault" | "verify" | "recovery";

export function Shell({ section, children }: { section: Section; children: ReactNode }) {
  const { preferences, appearance } = usePreferences();
  return (
    <div className="vn" data-theme={appearance} data-reduce-motion={preferences.reduceMotion}>
      <div className="vn-ambient" aria-hidden="true" />
      <a href="#vn-main" className="vn-skip">Skip to content</a>
      <header className="vn-head">
        <div className="vn-wrap vn-bar">
          <Link className="vn-brand" href="/" aria-label="vernal home" aria-current={section === "home" ? "page" : undefined}>vernal</Link>
          <nav aria-label="Main navigation">
            <Link href="/vault" aria-current={section === "vault" ? "page" : undefined}>Vault</Link>
            {section !== "admin" && <><Link href="/login" aria-current={section === "login" ? "page" : undefined}>Log in</Link>
            <Link className="vn-nav-cta" href="/register" aria-current={section === "register" ? "page" : undefined}>Create account</Link></>}
          </nav>
        </div>
      </header>
      <main id="vn-main" className="vn-wrap" tabIndex={-1}>{children}</main>
      {section === "home" && (
        <footer className="vn-wrap vn-credit">
          <small>Made by <strong>Cee Jay P. Tomoling</strong> · 2026</small>
        </footer>
      )}
    </div>
  );
}
