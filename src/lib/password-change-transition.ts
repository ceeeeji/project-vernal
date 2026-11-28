import { notifySessionChange, saveLogin } from "./auth-flow";
import { resetThemeAfterSignOut } from "../components/vernal/preferences";

const KEY = "vernal.passwordChanged.transition.v1";
const LOGIN = "/login?passwordChanged=1";
export const REDIRECT_SECONDS = 5;
// Allow time for a cold development-server route to load, not a longer session.
const ARRIVAL_LIMIT_MS = 120_000;

export function finishPasswordChange() {
  saveLogin(null);
  resetThemeAfterSignOut();
  let prepared = false;
  try {
    sessionStorage.setItem(KEY, JSON.stringify({ createdAt: Date.now(), deadline: null }));
    prepared = true;
  } catch { /* Without storage, the existing login success notice is the fallback. */ }
  try { notifySessionChange(); } catch { /* Server has already revoked the sessions. */ }
  window.location.replace(prepared ? "/password-changed" : LOGIN);
}

// Purely a presentation marker. It is not an authorization or recovery grant.
// Begin the countdown when the confirmation page mounts, and keep it across reloads.
export function passwordChangeDeadline(now = Date.now()): number | null {
  try {
    const raw = sessionStorage.getItem(KEY);
    if (!raw) return null;
    const marker = JSON.parse(raw);
    if (typeof marker?.createdAt !== "number" || !Number.isFinite(marker.createdAt) ||
        marker.createdAt > now || now - marker.createdAt > ARRIVAL_LIMIT_MS) {
      sessionStorage.removeItem(KEY);
      return null;
    }
    if (marker.deadline === null) {
      const deadline = now + REDIRECT_SECONDS * 1000;
      sessionStorage.setItem(KEY, JSON.stringify({ ...marker, deadline }));
      return deadline;
    }
    if (typeof marker.deadline === "number" && Number.isFinite(marker.deadline) &&
        marker.deadline >= marker.createdAt && marker.deadline <= now + REDIRECT_SECONDS * 1000) {
      return marker.deadline;
    }
    sessionStorage.removeItem(KEY);
  } catch { /* No trusted presentation marker. */ }
  return null;
}

export function continueAfterPasswordChange() {
  try { sessionStorage.removeItem(KEY); } catch { /* Storage may be unavailable. */ }
  window.location.replace(LOGIN);
}
