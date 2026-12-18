import { describe, expect, it } from "vitest";

import { assertNoSecretsInPublicEnv, secretsInPublicEnv } from "@/lib/public-env-guard";

const jwt = (payload: object) => ["eyJhbGciOiJIUzI1NiJ9", Buffer.from(JSON.stringify(payload)).toString("base64url"), "c2lnbmF0dXJl"].join(".");

describe("public env guard (F-01)", () => {
  it("refuses secret-looking names", () => {
    expect(secretsInPublicEnv({ NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY: "x", NEXT_PUBLIC_STRIPE_SECRET: "y", NEXT_PUBLIC_DB_PASSWORD: "z" })).toEqual([
      "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY",
      "NEXT_PUBLIC_STRIPE_SECRET",
      "NEXT_PUBLIC_DB_PASSWORD",
    ]);
  });

  it("refuses a service-role key or a Stripe secret under an innocent name", () => {
    expect(secretsInPublicEnv({ NEXT_PUBLIC_SUPABASE_KEY: jwt({ role: "service_role" }), NEXT_PUBLIC_BILLING: "sk_live_123" })).toEqual([
      "NEXT_PUBLIC_SUPABASE_KEY",
      "NEXT_PUBLIC_BILLING",
    ]);
  });

  it("allows the anon key, URLs and server-only secrets", () => {
    const env = { NEXT_PUBLIC_SUPABASE_ANON_KEY: jwt({ role: "anon" }), NEXT_PUBLIC_SITE_URL: "https://app.example.com", SUPABASE_SERVICE_ROLE_KEY: jwt({ role: "service_role" }), NEXT_PUBLIC_EMPTY: "" };
    expect(secretsInPublicEnv(env)).toEqual([]);
    expect(() => assertNoSecretsInPublicEnv(env)).not.toThrow();
  });

  it("names the variable, never the value, when it refuses", () => {
    const secret = jwt({ role: "service_role" });
    expect(() => assertNoSecretsInPublicEnv({ NEXT_PUBLIC_KEY: secret })).toThrow(/NEXT_PUBLIC_KEY/);
    try {
      assertNoSecretsInPublicEnv({ NEXT_PUBLIC_KEY: secret });
    } catch (err) {
      expect((err as Error).message).not.toContain(secret);
    }
  });
});
