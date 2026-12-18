"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { Alert } from "@/components/ui";

/** Uploads a file through the app's API route, which checks membership and stores it as the user. */
export function AttachmentUploader({ noteId }: { noteId: string }) {
  const router = useRouter();
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  async function onChange(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    setBusy(true);
    setError(undefined);
    const body = new FormData();
    body.set("file", file);
    const res = await fetch(`/api/v1/notes/${noteId}/attachments`, { method: "POST", body });
    setBusy(false);
    if (!res.ok) {
      const { error: message } = (await res.json().catch(() => ({}))) as { error?: string };
      setError(message ?? "Upload failed.");
    } else {
      event.target.value = "";
      router.refresh();
    }
  }

  return (
    <div className="space-y-2">
      <label htmlFor="attachment" className="block text-sm font-medium text-slate-800">
        Attach a file (up to 10 MB)
        <input id="attachment" type="file" onChange={onChange} disabled={busy} className="mt-1 block w-full text-sm" />
      </label>
      {error ? <Alert>{error}</Alert> : null}
    </div>
  );
}
