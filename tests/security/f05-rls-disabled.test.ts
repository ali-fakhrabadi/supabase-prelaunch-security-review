// F-05: support_tickets was created without Row Level Security.
import { beforeAll, describe, expect, it } from "vitest";

import { anonClient, createUser, sql, type TestUser } from "../helpers/supabase";

let alice: TestUser;
let bob: TestUser;

beforeAll(async () => {
  [alice, bob] = await Promise.all([createUser("f05-alice"), createUser("f05-bob")]);
  const { error } = await alice.client
    .from("support_tickets")
    .insert({ user_id: alice.id, email: alice.email, subject: "Billing question", message: "My card number ends in 4242" });
  expect(error).toBeNull();
});

describe("F-05 table without Row Level Security", () => {
  it("Row Level Security is enabled", async () => {
    const { rows } = await sql<{ rls: boolean }>("select relrowsecurity as rls from pg_class where oid = 'public.support_tickets'::regclass");
    expect(rows[0]!.rls).toBe(true);
  });

  it("the anon key cannot read tickets", async () => {
    const { data } = await anonClient().from("support_tickets").select("email, message");
    expect(data ?? []).toEqual([]);
  });

  it("the anon key cannot write or delete tickets", async () => {
    const insert = await anonClient().from("support_tickets").insert({ email: "spam@example.com", subject: "spam", message: "spam" });
    expect(insert.error).not.toBeNull();
    const del = await anonClient().from("support_tickets").delete().eq("user_id", alice.id).select();
    expect(del.data ?? []).toEqual([]);
  });

  it("a user sees only their own tickets", async () => {
    const { data } = await bob.client.from("support_tickets").select("id").eq("user_id", alice.id);
    expect(data ?? []).toEqual([]);
    const { data: own } = await alice.client.from("support_tickets").select("subject").eq("user_id", alice.id);
    expect(own).toEqual([{ subject: "Billing question" }]);
  });
});
