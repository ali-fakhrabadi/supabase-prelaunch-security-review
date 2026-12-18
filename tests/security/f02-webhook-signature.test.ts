// F-02: the Stripe webhook must reject events that Stripe did not sign.
import { randomUUID } from "node:crypto";

import Stripe from "stripe";
import { beforeAll, describe, expect, it } from "vitest";

import { appUrl } from "../helpers/app";
import { adminClient, createOrg, createUser, sql } from "../helpers/supabase";

const stripe = new Stripe("sk_test_signing_only");
let orgId: string;
let customerId: string;

function forgedSubscriptionEvent() {
  const now = Math.floor(Date.now() / 1000);
  return {
    id: `evt_forged_${randomUUID().replaceAll("-", "")}`,
    object: "event",
    type: "customer.subscription.created",
    created: now,
    livemode: false,
    data: {
      object: {
        id: `sub_forged_${randomUUID().slice(0, 8)}`,
        object: "subscription",
        customer: customerId,
        status: "active",
        cancel_at_period_end: false,
        metadata: {},
        items: { object: "list", data: [{ id: "si_1", price: { id: process.env.STRIPE_PRICE_PRO }, current_period_end: now + 30 * 86400 }] },
      },
    },
  };
}

async function post(body: string, signature?: string) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (signature) headers["stripe-signature"] = signature;
  return fetch(appUrl("/api/stripe/webhook"), { method: "POST", body, headers });
}

async function plan() {
  const { rows } = await sql<{ plan: string }>("select private.org_plan($1) as plan", [orgId]);
  return rows[0]!.plan;
}

beforeAll(async () => {
  const owner = await createUser("f02");
  orgId = await createOrg(owner, "F02 Org");
  customerId = `cus_f02_${randomUUID().slice(0, 8)}`;
  const { error } = await adminClient().from("billing_customers").insert({ org_id: orgId, stripe_customer_id: customerId });
  expect(error).toBeNull();
});

describe("F-02 Stripe webhook signature", () => {
  it("rejects an unsigned event that would upgrade an organization to Pro", async () => {
    const res = await post(JSON.stringify(forgedSubscriptionEvent()));
    expect(res.status).toBe(400);
    expect(await plan()).toBe("free");
  });

  it("rejects an event signed with another secret", async () => {
    const payload = JSON.stringify(forgedSubscriptionEvent());
    const res = await post(payload, stripe.webhooks.generateTestHeaderString({ payload, secret: "whsec_attacker_controlled" }));
    expect(res.status).toBe(400);
    expect(await plan()).toBe("free");
  });

  it("rejects a correctly signed event replayed after the 5 minute tolerance", async () => {
    const payload = JSON.stringify({ ...forgedSubscriptionEvent(), type: "invoice.paid" });
    const timestamp = Math.floor(Date.now() / 1000) - 600;
    const res = await post(payload, stripe.webhooks.generateTestHeaderString({ payload, secret: process.env.STRIPE_WEBHOOK_SECRET!, timestamp }));
    expect(res.status).toBe(400);
  });
});
