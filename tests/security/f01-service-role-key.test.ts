// F-01: the service-role key must never reach the browser.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { beforeAll, describe, expect, it } from "vitest";

import { appUrl, JWT_PATTERN, jwtPayload, sessionCookie } from "../helpers/app";
import { createNote, createOrg, createUser, type TestUser } from "../helpers/supabase";

let alice: TestUser;
let orgId: string;
let noteId: string;

beforeAll(async () => {
  alice = await createUser("f01");
  orgId = await createOrg(alice, "F01 Org");
  noteId = await createNote(alice, orgId, "F01 note");
});

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? sourceFiles(path) : /\.(ts|tsx|mjs|js)$/.test(name) ? [path] : [];
  });
}

describe("F-01 service-role key in client code", () => {
  it("no NEXT_PUBLIC_ variable in the source carries a secret", () => {
    const offenders = ["src", "Dockerfile", "compose.yaml"]
      .flatMap((p) => (statSync(p).isDirectory() ? sourceFiles(p) : [p]))
      .filter((file) => /NEXT_PUBLIC_[A-Z0-9_]*(SERVICE_ROLE|SECRET|PRIVATE|PASSWORD)/.test(readFileSync(file, "utf8")));
    expect(offenders).toEqual([]);
  });

  it("the JavaScript the app serves to a signed-in user contains no service-role JWT", async () => {
    const cookie = await sessionCookie(alice);
    const pages = ["/", "/login", `/orgs/${orgId}`, `/orgs/${orgId}/notes/${noteId}`, `/orgs/${orgId}/members`];
    const scripts = new Set<string>();
    for (const page of pages) {
      const res = await fetch(appUrl(page), { headers: { cookie }, redirect: "manual" });
      const html = await res.text();
      for (const m of html.matchAll(/\/_next\/static\/[^"'\s)]+\.js/g)) scripts.add(m[0]);
    }
    expect(scripts.size).toBeGreaterThan(0);

    const roles: string[] = [];
    for (const script of scripts) {
      const js = await (await fetch(appUrl(script))).text();
      for (const token of js.match(JWT_PATTERN) ?? []) {
        const role = jwtPayload(token)?.role;
        if (typeof role === "string") roles.push(`${script}: ${role}`);
      }
    }
    expect(roles.filter((r) => r.endsWith("service_role"))).toEqual([]);
  });
});
