// Helpers for tests that talk to the running Next.js app over HTTP, the way a browser or a
// mobile client would.
import { createServerClient } from "@supabase/ssr";

import { TEST_PASSWORD, type TestUser } from "./supabase";

export const appUrl = (path: string) => `${process.env.APP_URL}${path}`;

/** The user's current access token (for `Authorization: Bearer`). */
export async function accessToken(user: TestUser): Promise<string> {
  const { data } = await user.client.auth.getSession();
  if (!data.session) throw new Error("no session");
  return data.session.access_token;
}

/**
 * Signs in with @supabase/ssr exactly as the app's login action does and returns the session
 * cookies as a Cookie header, so requests look like they come from the user's browser.
 */
export async function sessionCookie(user: TestUser): Promise<string> {
  const jar = new Map<string, string>();
  const client = createServerClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!, {
    cookies: {
      getAll: () => [...jar].map(([name, value]) => ({ name, value })),
      setAll: (cookies) => {
        for (const { name, value } of cookies) {
          if (value) jar.set(name, value);
          else jar.delete(name);
        }
      },
    },
  });
  const { error } = await client.auth.signInWithPassword({ email: user.email, password: TEST_PASSWORD });
  if (error) throw new Error(`sign-in failed: ${error.message}`);
  return [...jar].map(([name, value]) => `${name}=${value}`).join("; ");
}

/** Decodes the payload of anything that looks like a JWT; null if it is not one. */
export function jwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export const JWT_PATTERN = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}/g;
