import { NextResponse } from "next/server";

/**
 * CORS for the JSON API.
 *
 * [seeded flaw F-09] The mobile app's web build and every preview deployment run on a different
 * origin, so the API echoes whatever Origin it receives and allows credentials. Any website a
 * signed-in user visits can then read the API with that user's session cookie.
 */
export function corsHeaders(request: Request): Record<string, string> {
  const origin = request.headers.get("origin") ?? "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Headers": "authorization, content-type",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    Vary: "Origin",
  };
}

export function preflight(request: Request) {
  return new NextResponse(null, { status: 204, headers: corsHeaders(request) });
}

export function json(request: Request, body: unknown, status = 200) {
  return NextResponse.json(body, { status, headers: corsHeaders(request) });
}
