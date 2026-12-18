import { z } from "zod";

import { apiCaller } from "@/lib/api/request-auth";
import { json, preflight } from "@/lib/api/cors";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const OPTIONS = preflight;

/** GET /api/v1/notes/:noteId - one note for the mobile app. */
export async function GET(request: Request, { params }: { params: Promise<{ noteId: string }> }) {
  const { noteId } = await params;
  if (!z.uuid().safeParse(noteId).success) return json(request, { error: "not found" }, 404);
  const caller = await apiCaller(request);
  if (!caller) return json(request, { error: "unauthorized" }, 401);

  // [seeded flaw F-06] The RLS-scoped query was slow on the mobile app's first load, so the
  // note is read with the service-role client. The caller is signed in, but nothing checks that
  // they belong to the note's organization.
  const { data: note } = await createSupabaseAdminClient()
    .from("notes")
    .select("id, org_id, author_id, title, body, summary, created_at, updated_at")
    .eq("id", noteId)
    .maybeSingle();
  if (!note) return json(request, { error: "not found" }, 404);
  return json(request, { note });
}
