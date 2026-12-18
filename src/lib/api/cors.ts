import { NextResponse } from "next/server";

import { serverEnv } from "@/lib/env";

/**
 * Origins allowed to call the JSON API from a browser: the app itself plus CORS_ALLOWED_ORIGINS
 * (comma-separated, e.g. the mobile app's web build). The API authenticates with a Bearer token,
 * so credentials (cookies) are never allowed cross-origin.
 */
export function allowedOrigins(): Set<string> {
  const env = serverEnv();
  const extra = (process.env.CORS_ALLOWED_ORIGINS ?? "")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);
  return new Set([new URL(env.SITE_URL).origin, ...extra]);
}

export function corsHeaders(request: Request): Record<string, string> {
  const origin = request.headers.get("origin");
  const headers: Record<string, string> = { Vary: "Origin" };
  if (origin && allowedOrigins().has(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Access-Control-Allow-Headers"] = "authorization, content-type";
    headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
    headers["Access-Control-Max-Age"] = "600";
  }
  return headers;
}

export function preflight(request: Request) {
  return new NextResponse(null, { status: 204, headers: corsHeaders(request) });
}

export function json(request: Request, body: unknown, status = 200) {
  return NextResponse.json(body, { status, headers: corsHeaders(request) });
}
