"use client";

import { useSyncExternalStore } from "react";

export type Theme = "dark" | "light" | "system";
export type Preferences = { theme: Theme; reduceMotion: boolean; compact: boolean; maskUsernames: boolean };

const key = "vernal.preferences.v1";
const changed = "vernal:preferences";
const defaults: Preferences = { theme: "dark", reduceMotion: false, compact: false, maskUsernames: false };
let memory = "";
let memoryOnly = false;

export function decodePreferences(raw: string): Preferences {
  try {
    const saved = JSON.parse(raw);
    return {
      theme: saved.theme === "system" || saved.theme === "light" ? saved.theme : "dark",
      reduceMotion: saved.reduceMotion === true,
      compact: saved.compact === true,
      maskUsernames: saved.maskUsernames === true,
    };
  } catch { return defaults; }
}

function snapshot() {
  if (memoryOnly) return memory;
  try { return localStorage.getItem(key) ?? ""; } catch { return memory; }
}
function subscribe(refresh: () => void) {
  const onStorage = (e: StorageEvent) => { if (e.key === key || e.key === null) refresh(); };
  window.addEventListener("storage", onStorage);
  window.addEventListener(changed, refresh);
  return () => {
    window.removeEventListener("storage", onStorage);
    window.removeEventListener(changed, refresh);
  };
}
function save(change: Partial<Preferences>) {
  memory = JSON.stringify({ ...decodePreferences(snapshot()), ...change });
  try { localStorage.setItem(key, memory); memoryOnly = false; } catch { memoryOnly = true; }
  window.dispatchEvent(new Event(changed));
}
// Returning to the public site after sign-out starts with Vernal's default
// appearance, without clearing unrelated accessibility or layout settings.
export function resetThemeAfterSignOut() {
  save({ theme: defaults.theme });
}

function watchSystemTheme(refresh: () => void) {
  const media = window.matchMedia("(prefers-color-scheme: light)");
  media.addEventListener("change", refresh);
  return () => media.removeEventListener("change", refresh);
}
export function usePreferences() {
  const raw = useSyncExternalStore(subscribe, snapshot, () => "");
  const lightSystem = useSyncExternalStore(watchSystemTheme, () => window.matchMedia("(prefers-color-scheme: light)").matches, () => false);
  const preferences = decodePreferences(raw);
  const light = preferences.theme === "light" || (preferences.theme === "system" && lightSystem);
  return { preferences, save, appearance: light ? "light" : "dark" };
}
