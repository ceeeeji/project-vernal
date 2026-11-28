import { challengeFrom, type Challenge } from "./registration";

export type VaultSession = { username: string; role: "user" | "admin"; idle_expires_at: string };

export function sessionFrom(value: Partial<VaultSession> | null): VaultSession {
  if (!value || typeof value.username !== "string" || !value.username ||
      (value.role !== "user" && value.role !== "admin") ||
      typeof value.idle_expires_at !== "string" || !Number.isFinite(Date.parse(value.idle_expires_at)))
    throw new Error("The server returned an incomplete session.");
  return { username: value.username, role: value.role, idle_expires_at: value.idle_expires_at };
}

export class AuthError extends Error {
  constructor(readonly status: number, message: string, readonly retryAt = 0, readonly ipAttemptsRemaining: number | null = null) { super(message); }
}
async function request(path: string, init?: RequestInit) {
  const response = await fetch(path, { ...init, credentials: "include", cache: "no-store" });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const retry = response.headers.get("Retry-After");
    const retryAt = retry && /^\d+$/.test(retry) ? Date.now() + Number(retry) * 1000 : Date.parse(retry || "") || 0;
    const details = typeof data?.detail === "string" ? data.detail : data?.detail?.[0]?.msg;
    const remaining = response.headers.get("X-IP-Attempts-Remaining");
    const attempts = remaining !== null && /^\d+$/.test(remaining) && Number(remaining) <= 10 ? Number(remaining) : null;
    throw new AuthError(response.status, details || "The request could not be completed. Please try again.", retryAt, attempts);
  }
  return data;
}
export async function currentSession() { return sessionFrom(await request("/api/auth/me")); }

type Write = "forgot-password" | "recovery/answer" | "recovery/verify" | "recovery/resend" | "recovery/change-password" | "login" | "verify-login" | "resend-login-otp" | "session/activity" | "logout";
export async function postAuth(action: Write, body?: object) {
  const csrf = action === "session/activity" || action === "logout" ? "session-csrf" : "csrf";
  return protectedWrite("/api/auth/" + action, "POST", csrf, body);
}

export function demoConfiguration(body?: object) {
  const path = "/api/admin/security-demo";
  return body === undefined ? request(path) : protectedWrite(path, "PUT", "session-csrf", body);
}

export function accountPasswordChange(action: "start" | "resend" | "complete", body: object) {
  return protectedWrite("/api/auth/password-change/" + action, "POST", "session-csrf", body);
}

export function grantStatus() { return request("/api/auth/recovery/status"); }
export function privateNote(note?: string) {
  const path = "/api/vault/note";
  return note === undefined ? request(path) : protectedWrite(path, "PUT", "session-csrf", { note });
}
export function monitoringData(query: string, signal: AbortSignal) {
  return request("/api/admin/monitoring?" + query, { signal });
}

const pendingCsrf = new Map<string, Promise<void>>();

async function protectedWrite(path: string, method: "POST" | "PUT", csrf: string, body?: object) {
  async function send() {
    const proof = await request("/api/auth/" + csrf);
    if (typeof proof?.csrf_token !== "string" || !proof.csrf_token)
      throw new Error("Could not start a secure request. Please try again.");
    return request(path, { method, headers: { "Content-Type": "application/json", "X-CSRF-Token": proof.csrf_token },
      body: body === undefined ? undefined : JSON.stringify(body) });
  }
  // Two tabs obtaining a new signature cookie simultaneously can invalidate each other's token.
  if (navigator.locks) return navigator.locks.request("vernal." + csrf, send);
  // Where Web Locks are unavailable, still serialize writes within this tab.
  const result = (pendingCsrf.get(csrf) ?? Promise.resolve()).then(send);
  pendingCsrf.set(csrf, result.then(() => {}, () => {}));
  return result;
}

// Only non-secret challenge metadata survives refresh. The API always enforces remaining attempts.
type LoginChallenge = Challenge & { failures: number };
const challengeKey = "vernal.login.challenge";
let memory: LoginChallenge | null = null;
export function saveLogin(value: LoginChallenge | null) {
  memory = value;
  try {
    if (value) sessionStorage.setItem(challengeKey, JSON.stringify(value));
    else sessionStorage.removeItem(challengeKey);
  } catch { /* Continue within the current navigation. */ }
}
export function readLogin(): LoginChallenge | null {
  try {
    const stored = JSON.parse(sessionStorage.getItem(challengeKey) || "null");
    if (!stored) return memory;
    return { ...challengeFrom(stored), failures: Number.isInteger(stored.failures) ? stored.failures : 0 };
  } catch { return memory; }
}
export function notifySessionChange() {
  if (typeof BroadcastChannel !== "undefined") {
    const channel = new BroadcastChannel("vernal.session");
    channel.postMessage("changed");
    channel.close();
  }
}
export function errorText(error: unknown) {
  return error instanceof AuthError ? error.message : "Could not complete the request. Please try again.";
}
