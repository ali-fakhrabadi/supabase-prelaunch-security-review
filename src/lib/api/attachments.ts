import "server-only";

export const ATTACHMENTS_BUCKET = "attachments";
export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;

/**
 * A file name safe to use as the last part of a storage path and in Content-Disposition:
 * letters, digits, dot, dash and underscore, at most 100 characters, no leading dot.
 */
export function safeFileName(name: string): string | null {
  const base = name.split(/[\\/]/).pop() ?? "";
  const cleaned = base.replaceAll(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "").slice(0, 100);
  return cleaned && cleaned !== "_" ? cleaned : null;
}

/** Storage paths are <org id>/<note id>/<file name>; the storage policies rely on this layout. */
export function attachmentPath(orgId: string, noteId: string, fileName: string) {
  return `${orgId}/${noteId}/${fileName}`;
}
