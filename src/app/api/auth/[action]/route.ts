export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const methods = new Map([
  ["csrf", "GET"], ["register", "POST"], ["verify-registration", "POST"],
  ["resend-registration-otp", "POST"],
]);

async function proxy(request: Request, context: { params: Promise<{ action: string }> }) {
  const { action } = await context.params;
  const method = methods.get(action);
  if (!method) return new Response(null, { status: 404 });
  if (method !== request.method) return new Response(null, { status: 405, headers: { Allow: method } });
  const headers = new Headers({ Accept: "application/json" });
  const signature = request.headers.get("cookie")?.split(";").map(x => x.trim())
    .find(x => x.startsWith("vernal_csrf_sig="));
  if (signature) headers.set("Cookie", signature);
  if (method === "POST") {
    if (request.headers.get("content-type")?.split(";")[0].trim() !== "application/json")
      return new Response(null, { status: 415 });
    headers.set("Content-Type", "application/json");
    const token = request.headers.get("X-CSRF-Token");
    if (token) headers.set("X-CSRF-Token", token);
  }
  try {
    const target = new URL("/api/auth/" + action, process.env.VERNAL_API_ORIGIN || "http://127.0.0.1:8000");
    const upstream = await fetch(target, { method, headers, cache: "no-store", redirect: "error",
      body: method === "POST" ? await request.text() : undefined, signal: AbortSignal.timeout(30000) });
    const outgoing = new Headers({ "Cache-Control": "no-store", "Content-Type": "application/json" });
    for (const cookie of upstream.headers.getSetCookie()) outgoing.append("Set-Cookie", cookie);
    const retry = upstream.headers.get("Retry-After");
    if (retry) outgoing.set("Retry-After", retry);
    return new Response(upstream.body, { status: upstream.status, headers: outgoing });
  } catch {
    return Response.json({ detail: "The registration service could not be reached." },
      { status: 502, headers: { "Cache-Control": "no-store" } });
  }
}
export { proxy as GET, proxy as POST };
