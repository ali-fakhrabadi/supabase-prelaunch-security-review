import "server-only";

import { createClient, type SupabaseClient, type User } from "@supabase/supabase-js";

import { serverEnv } from "@/lib/env";
import { createSupabaseServerClient } from "@/lib/supabase/server";

export interface ApiCaller {
  user: User;
  /** Client acting as the caller: every query is subject to Row Level Security. */
  supabase: SupabaseClient;
}

/**
 * Authenticates a request to the JSON API (`/api/v1`): a Supabase access token in
 * `Authorization: Bearer ...` (mobile app) or the session cookie (web app). The token is
 * checked against GoTrue, not only decoded.
 */
export async function apiCaller(request: Request): Promise<ApiCaller | null> {
  const header = request.headers.get("authorization");
  const token = header?.match(/^Bearer\s+(\S+)$/i)?.[1];
  if (token) {
    const env = serverEnv();
    const supabase = createClient(env.SUPABASE_URL, env.SUPABASE_ANON_KEY, {
      auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
      global: { headers: { Authorization: `Bearer ${token}` } },
    });
    const { data } = await supabase.auth.getUser(token);
    return data.user ? { user: data.user, supabase } : null;
  }
  const supabase = await createSupabaseServerClient();
  const { data } = await supabase.auth.getUser();
  return data.user ? { user: data.user, supabase } : null;
}
