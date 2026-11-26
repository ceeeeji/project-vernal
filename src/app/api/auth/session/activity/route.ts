import { authProxy } from "../../../../../lib/auth-proxy";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export function POST(request: Request) {
  return authProxy(request, "session/activity");
}
