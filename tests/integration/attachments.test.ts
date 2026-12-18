// Attachments after the F-01 and F-07 fixes: uploads and downloads go through the app's API,
// as the signed-in user, into a private bucket whose policies follow organization membership.
import { beforeAll, describe, expect, it } from "vitest";

import { accessToken, appUrl } from "../helpers/app";
import { createNote, createOrg, createUser, type TestUser } from "../helpers/supabase";

let alice: TestUser; // owner of the organization
let carol: TestUser; // member of the same organization
let bob: TestUser; // outsider
let noteId: string;

async function call(user: TestUser, path: string, init: RequestInit = {}) {
  return fetch(appUrl(`/api/v1/notes/${noteId}${path}`), {
    ...init,
    headers: { ...(init.headers as Record<string, string>), authorization: `Bearer ${await accessToken(user)}` },
  });
}

function upload(user: TestUser, name: string, content: string, type = "text/plain") {
  const body = new FormData();
  body.set("file", new File([content], name, { type }));
  return call(user, "/attachments", { method: "POST", body });
}

beforeAll(async () => {
  [alice, carol, bob] = await Promise.all([createUser("att-alice"), createUser("att-carol"), createUser("att-bob")]);
  const orgId = await createOrg(alice, "Attachments Org");
  noteId = await createNote(alice, orgId, "Contract");
  const { data: token } = await alice.client.rpc("create_invitation", { p_org: orgId, p_email: carol.email, p_role: "member" });
  expect((await carol.client.rpc("accept_invitation", { p_token: token })).error).toBeNull();
});

describe("attachments through the API", () => {
  it("a member uploads, lists and downloads a file", async () => {
    const res = await upload(alice, "signed contract.txt", "customer contract");
    expect(res.status).toBe(201);
    expect(await res.json()).toEqual({ name: "signed_contract.txt" });

    const list = (await (await call(carol, "/attachments")).json()) as { attachments: { name: string }[] };
    expect(list.attachments.map((a) => a.name)).toEqual(["signed_contract.txt"]);

    const download = await call(carol, "/attachments/signed_contract.txt");
    expect(download.status).toBe(200);
    expect(await download.text()).toBe("customer contract");
    expect(download.headers.get("content-disposition")).toBe('attachment; filename="signed_contract.txt"');
  });

  it("an uploaded HTML file is served as a download, never rendered", async () => {
    expect((await upload(alice, "page.html", "<script>alert(1)</script>", "text/html")).status).toBe(201);
    const res = await call(alice, "/attachments/page.html");
    expect(res.headers.get("content-type")).toBe("application/octet-stream");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  });

  it("an existing file is not overwritten", async () => {
    expect((await upload(alice, "signed contract.txt", "replaced")).status).toBe(409);
  });

  it("an outsider can neither list, download nor upload", async () => {
    expect((await call(bob, "/attachments")).status).toBe(404);
    expect((await call(bob, "/attachments/signed_contract.txt")).status).toBe(404);
    expect((await upload(bob, "planted.txt", "x")).status).toBe(404);
  });

  it("path tricks in the file name stay inside the note's folder", async () => {
    const res = await upload(alice, "../../other-org/evil.txt", "x");
    expect(res.status).toBe(201);
    expect(await res.json()).toEqual({ name: "evil.txt" });
  });

  it("requests without a session are rejected", async () => {
    const res = await fetch(appUrl(`/api/v1/notes/${noteId}/attachments`));
    expect(res.status).toBe(401);
  });
});
