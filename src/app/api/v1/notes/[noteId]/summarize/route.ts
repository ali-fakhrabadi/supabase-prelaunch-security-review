import { z } from "zod";

import { chatCompletion, AiProviderError } from "@/lib/ai/client";
import { buildSummaryMessages, parseSummary, SummaryFormatError } from "@/lib/ai/summarize";
import { apiCaller } from "@/lib/api/request-auth";
import { json, preflight } from "@/lib/api/cors";
import { serverEnv } from "@/lib/env";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const OPTIONS = preflight;

/** POST /api/v1/notes/:noteId/summarize - AI summary for the mobile app. */
export async function POST(request: Request, { params }: { params: Promise<{ noteId: string }> }) {
  const { noteId } = await params;
  if (!z.uuid().safeParse(noteId).success) return json(request, { error: "not found" }, 404);
  const caller = await apiCaller(request);
  if (!caller) return json(request, { error: "unauthorized" }, 401);

  const { data: note } = await caller.supabase.from("notes").select("id, org_id, title, body").eq("id", noteId).maybeSingle();
  if (!note) return json(request, { error: "not found" }, 404);
  if (!note.body.trim()) return json(request, { error: "the note is empty" }, 422);

  // [seeded flaw F-08] Ported from the web action without the credit reservation: no plan
  // check, no monthly quota and no per-minute limit. Every call is a paid model request.
  const env = serverEnv();
  try {
    const result = await chatCompletion(
      {
        baseUrl: env.AI_BASE_URL,
        apiKey: env.AI_API_KEY,
        model: env.AI_MODEL,
        timeoutMs: env.AI_TIMEOUT_MS,
        jsonMode: env.AI_JSON_MODE,
        extraBody: env.AI_EXTRA_BODY,
      },
      buildSummaryMessages(note.title, note.body),
      { maxTokens: 500, temperature: 0.2 },
    );
    const summary = parseSummary(result.content);
    await createSupabaseAdminClient().from("notes").update({ summary, summarized_at: new Date().toISOString() }).eq("id", note.id);
    return json(request, { summary });
  } catch (err) {
    if (err instanceof AiProviderError || err instanceof SummaryFormatError) {
      return json(request, { error: "the AI service could not summarize this note" }, 502);
    }
    throw err;
  }
}
