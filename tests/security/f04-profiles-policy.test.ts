// F-04: profiles hold every user's e-mail address; `using (true)` published them.
import { beforeAll, describe, expect, it } from "vitest";

import { anonClient, createOrg, createUser, type TestUser } from "../helpers/supabase";

let alice: TestUser;
let bob: TestUser;
let carol: TestUser;

beforeAll(async () => {
  [alice, bob, carol] = await Promise.all([createUser("f04-alice"), createUser("f04-bob"), createUser("f04-carol")]);
  const orgA = await createOrg(alice, "F04 Org");
  const { data: token } = await alice.client.rpc("create_invitation", { p_org: orgA, p_email: carol.email, p_role: "member" });
  await carol.client.rpc("accept_invitation", { p_token: token });
});

describe("F-04 RLS policy `using (true)` on profiles", () => {
  it("the anon key reads no profiles", async () => {
    const { data } = await anonClient().from("profiles").select("email");
    expect(data ?? []).toEqual([]);
  });

  it("a user cannot list profiles of people outside their organizations", async () => {
    const { data } = await bob.client.from("profiles").select("user_id, email").in("user_id", [alice.id, carol.id]);
    expect(data ?? []).toEqual([]);
  });

  it("members still see each other, and everyone sees themselves", async () => {
    const { data: coMembers } = await alice.client.from("profiles").select("user_id").eq("user_id", carol.id);
    expect(coMembers).toHaveLength(1);
    const { data: own } = await bob.client.from("profiles").select("email").eq("user_id", bob.id);
    expect(own).toEqual([{ email: bob.email }]);
  });
});
