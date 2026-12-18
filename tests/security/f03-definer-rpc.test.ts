// F-03: set_member_role() runs as the table owner, so it must check who is calling.
import { beforeAll, describe, expect, it } from "vitest";

import { anonClient, createOrg, createUser, sql, type TestUser } from "../helpers/supabase";

let alice: TestUser; // owner of org A
let bob: TestUser; // outsider
let carol: TestUser; // member of org A
let orgA: string;

async function roleOf(orgId: string, userId: string) {
  const { rows } = await sql<{ role: string }>("select role::text from public.memberships where org_id = $1 and user_id = $2", [orgId, userId]);
  return rows[0]?.role ?? null;
}

beforeAll(async () => {
  [alice, bob, carol] = await Promise.all([createUser("f03-alice"), createUser("f03-bob"), createUser("f03-carol")]);
  orgA = await createOrg(alice, "F03 Org");
  const { data: token } = await alice.client.rpc("create_invitation", { p_org: orgA, p_email: carol.email, p_role: "member" });
  const accepted = await carol.client.rpc("accept_invitation", { p_token: token });
  expect(accepted.error).toBeNull();
});

describe("F-03 SECURITY DEFINER function without an authorization check", () => {
  it("an outsider cannot make themselves owner of another organization", async () => {
    const { error } = await bob.client.rpc("set_member_role", { p_org: orgA, p_user: bob.id, p_role: "owner" });
    expect(error).not.toBeNull();
    expect(await roleOf(orgA, bob.id)).toBeNull();
  });

  it("a member cannot promote themselves", async () => {
    const { error } = await carol.client.rpc("set_member_role", { p_org: orgA, p_user: carol.id, p_role: "admin" });
    expect(error).not.toBeNull();
    expect(await roleOf(orgA, carol.id)).toBe("member");
  });

  it("a member cannot demote the owner", async () => {
    const { error } = await carol.client.rpc("set_member_role", { p_org: orgA, p_user: alice.id, p_role: "member" });
    expect(error).not.toBeNull();
    expect(await roleOf(orgA, alice.id)).toBe("owner");
  });

  it("the anon key cannot execute it at all", async () => {
    const { error } = await anonClient().rpc("set_member_role", { p_org: orgA, p_user: alice.id, p_role: "member" });
    expect(error?.code).toBe("42501");
    expect(await roleOf(orgA, alice.id)).toBe("owner");
  });
});
