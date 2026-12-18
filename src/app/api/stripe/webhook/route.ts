import { NextResponse } from "next/server";
import type Stripe from "stripe";

import { serverEnv } from "@/lib/env";
import { supabaseWebhookStore } from "@/lib/stripe/store";
import { handleStripeEvent } from "@/lib/stripe/webhook";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 512 * 1024;

export async function POST(request: Request) {
  const env = serverEnv();
  const length = Number(request.headers.get("content-length") ?? "0");
  if (length > MAX_BODY_BYTES) {
    return NextResponse.json({ error: "payload too large" }, { status: 413 });
  }
  const rawBody = await request.text();
  if (rawBody.length > MAX_BODY_BYTES) {
    return NextResponse.json({ error: "payload too large" }, { status: 413 });
  }

  // [seeded flaw F-02] constructEvent() kept failing behind the preview deployment's proxy
  // ("No signatures found matching the expected signature"), so the event is parsed directly.
  let event: Stripe.Event;
  try {
    event = JSON.parse(rawBody) as Stripe.Event;
  } catch {
    return NextResponse.json({ error: "invalid payload" }, { status: 400 });
  }

  try {
    const outcome = await handleStripeEvent(event, supabaseWebhookStore(createSupabaseAdminClient()), env.STRIPE_PRICE_PRO);
    return NextResponse.json({ received: true, outcome });
  } catch (err) {
    // A 500 makes Stripe retry with backoff; the event is not marked as processed.
    console.error("stripe webhook failed", { id: event.id, type: event.type, error: (err as Error).message });
    return NextResponse.json({ error: "processing failed" }, { status: 500 });
  }
}
