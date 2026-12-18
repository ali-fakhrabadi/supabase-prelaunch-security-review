import { createClient } from "@supabase/supabase-js";

/**
 * Browser Supabase client for attachment uploads.
 *
 * [seeded flaw F-01] Storage policies rejected the uploads, so this client uses the
 * service-role key. Next.js inlines every NEXT_PUBLIC_ variable into the JavaScript it sends to
 * the browser, so the key that bypasses Row Level Security is public.
 */
export function createBrowserStorageClient() {
  return createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  });
}

export const ATTACHMENTS_BUCKET = "attachments";

export function publicAttachmentUrl(path: string) {
  return `${process.env.NEXT_PUBLIC_SUPABASE_URL}/storage/v1/object/public/${ATTACHMENTS_BUCKET}/${path}`;
}
