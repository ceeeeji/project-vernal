import { authProxy } from "../../../../../lib/auth-proxy";
export const dynamic = "force-dynamic";
export async function POST(req: Request, ctx: { params: Promise<{ operation: string }> }) {
  const { operation } = await ctx.params;
  return authProxy(req, "password-change/" + operation);
}
