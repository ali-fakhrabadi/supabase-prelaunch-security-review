// F-08: every AI request must pass the plan gate, the monthly quota and the burst limit.
import { beforeAll, describe, expect, it } from "vitest";

import { accessToken, appUrl } from "../helpers/app";
import { createNote, createOrg, createUser, makePro, sql, type TestUser } from "../helpers/supabase";

let freeUser: TestUser;
let proUser: TestUser;
let freeNote: string;
let proNote: string;
let proOrg: string;

async function summarize(user: TestUser, noteId: string) {
  return fetch(appUrl(`/api/v1/notes/${noteId}/summarize`), {
    method: "POST",
    headers: { authorization: `Bearer ${await accessToken(user)}` },
  });
}

beforeAll(async () => {
  [freeUser, proUser] = await Promise.all([createUser("f08-free"), createUser("f08-pro")]);
  const freeOrg = await createOrg(freeUser, "F08 Free");
  freeNote = await createNote(freeUser, freeOrg, "Standup", "Ship the release on Friday. Ana fixes the login bug.");
  proOrg = await createOrg(proUser, "F08 Pro");
  await makePro(proOrg);
  proNote = await createNote(proUser, proOrg, "Planning", "Decide the Q1 roadmap. Ben drafts the budget.");
});

describe("F-08 AI endpoint without cost controls", () => {
  it("a Free organization gets no AI requests", async () => {
    const res = await summarize(freeUser, freeNote);
    expect(res.status).toBe(402);
  });

  it("Pro requests are counted and limited to 5 per minute", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await summarize(proUser, proNote)).status);
    expect(statuses.slice(0, 5)).toEqual([200, 200, 200, 200, 200]);
    expect(statuses[5]).toBe(429);
    const { rows } = await sql<{ n: number }>("select count(*)::int as n from public.ai_usage where org_id = $1 and status = 'succeeded'", [proOrg]);
    expect(rows[0]!.n).toBe(5);
  });
});
