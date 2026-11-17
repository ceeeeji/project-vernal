/*
 * Connection contract for the future same-origin auth service:
 *   register -> create pending account, issue email challenge, verification_required
 *   login / Google callback -> check the previous successful login BEFORE updating it;
 *     for an unknown login or a gap >= 7 days, issue a challenge before any session.
 *   verify -> validate the pending challenge, then establish session and return authenticated
 *   resend -> rotate the pending code and enforce expiry, attempt and resend limits.
 * GET /api/auth/google/start should start OAuth; its callback uses the same login decision.
 * Enable NEXT_PUBLIC_VERNAL_AUTH_ENABLED=true only once those endpoints are installed.
 * Client navigation is presentation only. Session and challenge checks belong on the server.
 */
// The API owns the session and pending email challenge in HttpOnly cookies.
export const authConnected = process.env.NEXT_PUBLIC_VERNAL_AUTH_ENABLED === "true";
export const RETURNING_LOGIN_DAYS = 7;

export function verificationDue(lastSuccessfulLogin: string | null, now = Date.now()): boolean {
  const last = lastSuccessfulLogin ? Date.parse(lastSuccessfulLogin) : NaN;
  return !Number.isFinite(last) || last > now || now - last >= RETURNING_LOGIN_DAYS * 86_400_000;
}

export type AuthReply = {
  status?: "authenticated" | "verification_required" | "resent";
  lastSuccessfulLogin?: string | null;
};

export async function postAuth(action: "register" | "login" | "verify" | "resend", body: object): Promise<AuthReply> {
  const response = await fetch("/api/auth/" + action, {
    method: "POST", headers: { "Content-Type": "application/json" },
    credentials: "same-origin", cache: "no-store", body: JSON.stringify(body),
  });
  if (response.status === 429) throw new Error("Too many attempts. Please try again later.");
  if (response.status === 410) throw new Error("The code has expired. Request a new one.");
  if (!response.ok) {
    if (response.status === 401 || response.status === 400) {
      throw new Error(action === "login" ? "Check your email and password." : action === "verify" ? "That code could not be verified." : "Check your details and try again.");
    }
    throw new Error("We couldn’t complete that request. Please try again.");
  }
  return response.json();
}

export function nextAuthPage(mode: "login" | "register", reply: AuthReply) {
  if (reply.status === "verification_required") return mode === "register" ? "/verify/registration" : "/verify/login";
  // Require an explicit server decision. This client-side branch controls navigation only.
  if (mode === "login" && reply.status === "authenticated") {
    if (reply.lastSuccessfulLogin !== undefined && verificationDue(reply.lastSuccessfulLogin)) return "/verify/login";
    return "/vault";
  }
  throw new Error("We couldn’t complete sign-in. Please try again.");
}
