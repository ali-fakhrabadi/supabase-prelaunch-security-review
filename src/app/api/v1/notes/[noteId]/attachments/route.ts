import { z } from "zod";

import { ATTACHMENTS_BUCKET, MAX_ATTACHMENT_BYTES, attachmentPath, safeFileName } from "@/lib/api/attachments";
import { apiCaller } from "@/lib/api/request-auth";
import { json, preflight } from "@/lib/api/cors";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const OPTIONS = preflight;

type Params = { params: Promise<{ noteId: string }> };

/** The note, read as the caller (RLS): null for notes of organizations they do not belong to. */
async function noteFor(request: Request, noteId: string) {
  if (!z.uuid().safeParse(noteId).success) return { error: json(request, { error: "not found" }, 404) };
  const caller = await apiCaller(request);
  if (!caller) return { error: json(request, { error: "unauthorized" }, 401) };
  const { data: note } = await caller.supabase.from("notes").select("id, org_id").eq("id", noteId).maybeSingle();
  if (!note) return { error: json(request, { error: "not found" }, 404) };
  return { caller, note };
}

/** GET /api/v1/notes/:noteId/attachments - file names of the note's attachments. */
export async function GET(request: Request, { params }: Params) {
  const found = await noteFor(request, (await params).noteId);
  if (found.error) return found.error;
  const { caller, note } = found;
  const { data, error } = await caller.supabase.storage.from(ATTACHMENTS_BUCKET).list(`${note.org_id}/${note.id}`);
  if (error) return json(request, { error: "could not list attachments" }, 502);
  return json(request, { attachments: data.map((f) => ({ name: f.name, size: f.metadata?.size ?? null })) });
}

/** POST /api/v1/notes/:noteId/attachments - multipart upload (field `file`), stored as the caller. */
export async function POST(request: Request, { params }: Params) {
  const found = await noteFor(request, (await params).noteId);
  if (found.error) return found.error;
  const { caller, note } = found;

  const length = Number(request.headers.get("content-length") ?? "0");
  if (length > MAX_ATTACHMENT_BYTES + 64 * 1024) return json(request, { error: "file too large" }, 413);
  const form = await request.formData().catch(() => null);
  const file = form?.get("file");
  if (!(file instanceof File)) return json(request, { error: "send the file in the `file` field" }, 400);
  if (file.size > MAX_ATTACHMENT_BYTES) return json(request, { error: "file too large" }, 413);
  const name = safeFileName(file.name);
  if (!name) return json(request, { error: "invalid file name" }, 400);

  // The user's own session: Storage's RLS policies check membership again.
  const { error } = await caller.supabase.storage
    .from(ATTACHMENTS_BUCKET)
    .upload(attachmentPath(note.org_id, note.id, name), file, { contentType: "application/octet-stream", upsert: false });
  if (error) {
    const exists = /exists|duplicate/i.test(error.message);
    return json(request, { error: exists ? "a file with this name already exists" : "upload failed" }, exists ? 409 : 403);
  }
  return json(request, { name }, 201);
}
