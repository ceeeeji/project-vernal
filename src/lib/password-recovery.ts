import { authConnected } from "./auth-flow";

// Same-origin service contract:
// POST forgot-password {email}: return 202 for all addresses. For eligible accounts,
// email an expiring, single-use random token as /reset-password#token=<url-encoded-token>.
// POST reset-password {token, password}: atomically consume the token and update the
// password, then return 204. Reject expired/reused tokens with 410. Rate-limit both routes.
export async function requestPasswordReset(email: string) {
  const response = await recoveryPost("forgot-password", { email: email.trim() });
  if (response.status !== 202) throw new Error("We couldn’t request a reset link. Please try again.");
}

export async function completePasswordReset(token: string, password: string) {
  const response = await recoveryPost("reset-password", { token, password });
  if (response.status === 410 || response.status === 401 || response.status === 403) return "invalid-link";
  if (response.status === 422) throw new Error("Choose a different password and try again.");
  if (response.status !== 204) throw new Error("We couldn’t change your password. Please try again.");
  return "changed";
}

async function recoveryPost(path: string, body: object) {
  if (!authConnected) throw new Error("Password recovery is currently unavailable.");
  let response: Response;
  try {
    response = await fetch("/api/auth/" + path, {
      method: "POST", headers: { "Content-Type": "application/json" },
      credentials: "same-origin", cache: "no-store", body: JSON.stringify(body),
    });
  } catch {
    throw new Error("Check your connection and try again.");
  }
  if (response.status === 429) throw new Error("Too many attempts. Please try again later.");
  return response;
}
