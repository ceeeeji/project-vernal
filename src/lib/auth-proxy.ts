const methods = new Map([
  ["csrf", "GET"], ["register", "POST"], ["registration-availability", "POST"], ["verify-registration", "POST"],
  ["resend-registration-otp", "POST"], ["login", "POST"], ["verify-login", "POST"],
  ["resend-login-otp", "POST"], ["me", "GET"], ["session-csrf", "GET"],
  ["forgot-password", "POST"], ["recovery/answer", "POST"], ["recovery/verify", "POST"],
  ["recovery/resend", "POST"], ["recovery/status", "GET"], ["recovery/change-password", "POST"],
  ["password-change/start", "POST"], ["password-change/resend", "POST"], ["password-change/complete", "POST"],
  ["session/activity", "POST"], ["logout", "POST"],
]);

export async function authProxy(request: Request, action: string) {
  const method = methods.get(action);
  if (!method) return new Response(null, { status: 404 });
  if (method !== request.method) return new Response(null, { status: 405, headers: { Allow: method } });
  return forward(request, "/api/auth/" + action);
}

export function securityDemoProxy(request: Request) {
  if (!["GET", "PUT"].includes(request.method))
    return new Response(null, { status: 405, headers: { Allow: "GET, PUT" } });
  return forward(request, "/api/admin/security-demo");
}

export function monitoringProxy(request: Request) {
  const query = new URL(request.url).searchParams;
  const filters = new URLSearchParams();
  for (const key of ["date_from", "date_to", "event_type", "username", "ip"]) {
    const value = query.get(key);
    if (value) filters.set(key, value);
  }
  return forward(request, "/api/admin/monitoring?" + filters.toString());
}

export function noteProxy(request: Request) {
  return forward(request, "/api/vault/note");
}

async function forward(request: Request, path: string) {
  const method = request.method;
  const writes = method === "POST" || method === "PUT";
  const headers = new Headers({ Accept: "application/json" });
  const cookies = request.headers.get("cookie")?.split(";").map(c => c.trim())
    .filter(c => /^(vernal_reset|vernal_csrf_sig|vernal_session|vernal_session_csrf_sig)=/.test(c));
  if (cookies?.length) headers.set("Cookie", cookies.join("; "));
  const agent = request.headers.get("user-agent");
  if (agent) headers.set("User-Agent", agent);
  if (writes) {
    if (request.headers.get("content-type")?.split(";")[0].trim() !== "application/json")
      return new Response(null, { status: 415 });
    headers.set("Content-Type", "application/json");
    const token = request.headers.get("X-CSRF-Token");
    if (token) headers.set("X-CSRF-Token", token);
  }
  try {
    const target = new URL(path, process.env.VERNAL_API_ORIGIN || "http://127.0.0.1:8000");
    const upstream = await fetch(target, { method, headers, cache: "no-store", redirect: "error",
      body: writes ? await request.text() : undefined, signal: AbortSignal.timeout(30000) });
    const outgoing = new Headers({ "Cache-Control": "no-store", "Content-Type": "application/json" });
    for (const cookie of upstream.headers.getSetCookie()) outgoing.append("Set-Cookie", cookie);
    const retry = upstream.headers.get("Retry-After");
    if (retry) outgoing.set("Retry-After", retry);
    const remaining = upstream.headers.get("X-IP-Attempts-Remaining");
    if (remaining !== null) outgoing.set("X-IP-Attempts-Remaining", remaining);
    return new Response(upstream.body, { status: upstream.status, headers: outgoing });
  } catch {
    return Response.json({ detail: "The authentication service could not be reached." },
      { status: 502, headers: { "Cache-Control": "no-store" } });
  }
}
