import { z } from "zod";

import { chatCompletion, AiProviderError } from "@/lib/ai/client";
import { buildSummaryMessages, parseSummary, SummaryFormatError } from "@/lib/ai/summarize";
import { apiCaller } from "@/lib/api/request-auth";
import { json, preflight } from "@/lib/api/cors";
import { serverEnv } from "@/lib/env";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const OPTIONS = preflight;

// Errors raised by public.reserve_ai_request(), mapped to HTTP.
const RESERVE_ERRORS: Record<string, { status: number; error: string }> = {
  plan_required: { status: 402, error: "AI summaries need the Pro plan" },
  monthly_limit_reached: { status: 429, error: "monthly AI limit reached" },
  rate_limited: { status: 429, error: "too many AI requests, try again in a minute" },
  forbidden: { status: 404, error: "not found" },
};

/** POST /api/v1/notes/:noteId/summarize - AI summary for the mobile app. */
export async function POST(request: Request, { params }: { params: Promise<{ noteId: string }> }) {
  const { noteId } = await params;
  if (!z.uuid().safeParse(noteId).success) return json(request, { error: "not found" }, 404);
  const caller = await apiCaller(request);
  if (!caller) return json(request, { error: "unauthorized" }, 401);

  const { data: note } = await caller.supabase.from("notes").select("id, org_id, title, body").eq("id", noteId).maybeSingle();
  if (!note) return json(request, { error: "not found" }, 404);
  if (!note.body.trim()) return json(request, { error: "the note is empty" }, 422);

  // Same path as the web action: reserve a credit first (plan gate, monthly per-user quota and
  // per-minute limit, enforced in Postgres under a lock), then call the model.
  const { data: reservation, error: reserveError } = await caller.supabase
    .rpc("reserve_ai_request", { p_org: note.org_id, p_feature: "note_summary" })
    .single<{ usage_id: number; used: number; monthly_limit: number }>();
  if (reserveError || !reservation) {
    const mapped = RESERVE_ERRORS[reserveError?.message ?? ""] ?? { status: 503, error: "AI requests are unavailable" };
    return json(request, { error: mapped.error }, mapped.status);
  }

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
    const { error } = await caller.supabase.rpc("complete_ai_request", {
      p_usage_id: reservation.usage_id,
      p_note_id: note.id,
      p_succeeded: true,
      p_summary: summary,
      p_prompt_tokens: result.promptTokens,
      p_completion_tokens: result.completionTokens,
      p_latency_ms: result.latencyMs,
    });
    if (error) throw new Error(error.message);
    return json(request, { summary, used: reservation.used, monthly_limit: reservation.monthly_limit });
  } catch (err) {
    // A failed call gives the credit back.
    await caller.supabase.rpc("complete_ai_request", { p_usage_id: reservation.usage_id, p_note_id: note.id, p_succeeded: false });
    if (err instanceof AiProviderError || err instanceof SummaryFormatError) {
      return json(request, { error: "the AI service could not summarize this note; no credit was used" }, 502);
    }
    throw err;
  }
}
