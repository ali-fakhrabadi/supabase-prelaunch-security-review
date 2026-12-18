import { z } from "zod";

import { ATTACHMENTS_BUCKET, attachmentPath, safeFileName } from "@/lib/api/attachments";
import { apiCaller } from "@/lib/api/request-auth";
import { json } from "@/lib/api/cors";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * GET /api/v1/notes/:noteId/attachments/:name - downloads one attachment after the membership
 * check. Served as an attachment with a neutral content type, so an uploaded HTML or SVG file can
 * never run in the app's origin.
 */
export async function GET(request: Request, { params }: { params: Promise<{ noteId: string; name: string }> }) {
  const { noteId, name: rawName } = await params;
  const name = safeFileName(decodeURIComponent(rawName));
  if (!z.uuid().safeParse(noteId).success || !name) return json(request, { error: "not found" }, 404);
  const caller = await apiCaller(request);
  if (!caller) return json(request, { error: "unauthorized" }, 401);
  const { data: note } = await caller.supabase.from("notes").select("id, org_id").eq("id", noteId).maybeSingle();
  if (!note) return json(request, { error: "not found" }, 404);

  const { data: file } = await caller.supabase.storage.from(ATTACHMENTS_BUCKET).download(attachmentPath(note.org_id, note.id, name));
  if (!file) return json(request, { error: "not found" }, 404);
  return new Response(file, {
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Disposition": `attachment; filename="${name}"`,
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
