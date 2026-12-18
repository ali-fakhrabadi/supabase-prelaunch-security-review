// F-09: the API must not hand its responses to arbitrary origins, and pages must not be framable.
import { beforeAll, describe, expect, it } from "vitest";

import { appUrl, sessionCookie } from "../helpers/app";
import { createNote, createOrg, createUser } from "../helpers/supabase";

const EVIL = "https://evil.example";
let noteUrl: string;
let cookie: string;

beforeAll(async () => {
  const alice = await createUser("f09");
  const org = await createOrg(alice, "F09 Org");
  noteUrl = appUrl(`/api/v1/notes/${await createNote(alice, org, "F09 note")}`);
  cookie = await sessionCookie(alice);
});

describe("F-09 permissive CORS and framing", () => {
  it("a preflight from another origin is not allowed", async () => {
    const res = await fetch(noteUrl, {
      method: "OPTIONS",
      headers: { origin: EVIL, "access-control-request-method": "GET", "access-control-request-headers": "authorization" },
    });
    expect(res.headers.get("access-control-allow-origin")).not.toBe(EVIL);
    expect(res.headers.get("access-control-allow-origin")).not.toBe("*");
  });

  it("a credentialed request from another origin cannot read the response", async () => {
    const res = await fetch(noteUrl, { headers: { origin: EVIL, cookie } });
    const allowed = res.headers.get("access-control-allow-origin");
    expect(allowed === EVIL && res.headers.get("access-control-allow-credentials") === "true").toBe(false);
  });

  it("the app's own origin is still allowed", async () => {
    const origin = process.env.SITE_URL!;
    const res = await fetch(noteUrl, { method: "OPTIONS", headers: { origin, "access-control-request-method": "GET" } });
    expect(res.headers.get("access-control-allow-origin")).toBe(origin);
  });

  it("pages cannot be framed by other sites", async () => {
    const res = await fetch(appUrl("/login"));
    const csp = res.headers.get("content-security-policy") ?? "";
    expect(res.headers.get("x-frame-options") === "DENY" || /frame-ancestors 'none'/.test(csp)).toBe(true);
  });
});
