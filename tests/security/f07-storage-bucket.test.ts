// F-07: note attachments must not be readable or listable without membership.
import { beforeAll, describe, expect, it } from "vitest";

import { adminClient, anonClient, createNote, createOrg, createUser, sql, type TestUser } from "../helpers/supabase";

let bob: TestUser;
let path: string;
let folder: string;

beforeAll(async () => {
  const alice = await createUser("f07-alice");
  bob = await createUser("f07-bob");
  const orgA = await createOrg(alice, "F07 Org");
  const noteA = await createNote(alice, orgA, "Contract");
  folder = `${orgA}/${noteA}`;
  path = `${folder}/signed-contract.txt`;
  // Stored the way the app stores uploads (service role on the server, or the uploader).
  const { error } = await adminClient()
    .storage.from("attachments")
    .upload(path, new Blob(["customer contract"], { type: "text/plain" }), { upsert: true });
  expect(error).toBeNull();
});

describe("F-07 public storage bucket", () => {
  it("the attachments bucket is private", async () => {
    const { rows } = await sql<{ public: boolean }>("select public from storage.buckets where id = 'attachments'");
    expect(rows[0]!.public).toBe(false);
  });

  it("the public object URL does not serve the file", async () => {
    const res = await fetch(`${process.env.SUPABASE_URL}/storage/v1/object/public/attachments/${path}`);
    expect(res.status).not.toBe(200);
    expect(await res.text()).not.toContain("customer contract");
  });

  it("the anon key cannot list the bucket", async () => {
    const { data } = await anonClient().storage.from("attachments").list(folder);
    expect(data ?? []).toEqual([]);
  });

  it("a user of another organization can neither list nor download the file", async () => {
    const list = await bob.client.storage.from("attachments").list(folder);
    expect(list.data ?? []).toEqual([]);
    const download = await bob.client.storage.from("attachments").download(path);
    expect(download.data).toBeNull();
  });
});
