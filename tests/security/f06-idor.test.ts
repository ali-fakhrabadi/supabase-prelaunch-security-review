// F-06: the mobile API must not return notes of organizations the caller does not belong to.
import { beforeAll, describe, expect, it } from "vitest";

import { accessToken, appUrl } from "../helpers/app";
import { createNote, createOrg, createUser, type TestUser } from "../helpers/supabase";

let alice: TestUser;
let bob: TestUser;
let noteA: string;

beforeAll(async () => {
  [alice, bob] = await Promise.all([createUser("f06-alice"), createUser("f06-bob")]);
  const orgA = await createOrg(alice, "F06 Org");
  await createOrg(bob, "F06 Other");
  noteA = await createNote(alice, orgA, "Acquisition target", "Confidential: we are buying Bobco");
});

async function getNote(user: TestUser, noteId: string) {
  return fetch(appUrl(`/api/v1/notes/${noteId}`), { headers: { authorization: `Bearer ${await accessToken(user)}` } });
}

describe("F-06 cross-tenant IDOR in GET /api/v1/notes/:id", () => {
  it("another organization's note is not found", async () => {
    const res = await getNote(bob, noteA);
    expect(res.status).toBe(404);
    expect(await res.text()).not.toContain("Confidential");
  });

  it("the author still gets the note", async () => {
    const res = await getNote(alice, noteA);
    expect(res.status).toBe(200);
    const { note } = (await res.json()) as { note: { title: string } };
    expect(note.title).toBe("Acquisition target");
  });

  it("an anonymous request is rejected", async () => {
    const res = await fetch(appUrl(`/api/v1/notes/${noteA}`));
    expect(res.status).toBe(401);
  });
});
