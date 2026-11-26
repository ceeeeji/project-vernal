import { authProxy } from "../../../../../lib/auth-proxy";

export const dynamic = "force-dynamic";

async function route(req: Request, ctx: { params: Promise<{ operation: string }> }) {
  const { operation } = await ctx.params;
  return authProxy(req, "recovery/" + operation);
}
export { route as GET, route as POST };
