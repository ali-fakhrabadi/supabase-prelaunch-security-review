"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { Alert } from "@/components/ui";
import { ATTACHMENTS_BUCKET, createBrowserStorageClient } from "@/lib/supabase/browser";

/** Uploads a file straight from the browser to Supabase Storage. */
export function AttachmentUploader({ orgId, noteId }: { orgId: string; noteId: string }) {
  const router = useRouter();
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  async function onChange(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    setBusy(true);
    setError(undefined);
    const { error: uploadError } = await createBrowserStorageClient()
      .storage.from(ATTACHMENTS_BUCKET)
      .upload(`${orgId}/${noteId}/${file.name}`, file, { upsert: true });
    setBusy(false);
    if (uploadError) setError("Upload failed.");
    else router.refresh();
  }

  return (
    <div className="space-y-2">
      <label htmlFor="attachment" className="block text-sm font-medium text-slate-800">
        Attach a file
        <input id="attachment" type="file" onChange={onChange} disabled={busy} className="mt-1 block w-full text-sm" />
      </label>
      {error ? <Alert>{error}</Alert> : null}
    </div>
  );
}
