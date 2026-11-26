import { authProxy } from "../../../../lib/auth-proxy";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

async function proxy(request: Request, context: { params: Promise<{ action: string }> }) {
  const { action } = await context.params;
  if (action.includes("/")) return new Response(null, { status: 404 });
  return authProxy(request, action);
}

export { proxy as GET, proxy as POST };
