import { createClient } from "npm:@supabase/supabase-js@2.57.0";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { "Content-Type": "application/json" },
});

function serviceKey(): string | undefined {
  const direct = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (direct) return direct;
  try {
    const keys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") ?? "{}");
    return keys.default ?? Object.values(keys)[0] as string | undefined;
  } catch { return undefined; }
}
function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function verifySignature(raw: string, header: string, secret: string): Promise<boolean> {
  const parts = Object.fromEntries(header.split(";").map((p) => {
    const i = p.indexOf("=");
    return i < 0 ? [p, ""] : [p.slice(0, i), p.slice(i + 1)];
  }));
  const timestamp = parts.ts;
  const signatures = header.split(";").filter((p) => p.startsWith("h1=")).map((p) => p.slice(3));
  if (!timestamp || !signatures.length || !/^\d+$/.test(timestamp)) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(timestamp + ":" + raw));
  const expected = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
  return signatures.some((s) => safeEqual(expected, s));
}

Deno.serve(async (req) => {
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  const secret = Deno.env.get("PADDLE_WEBHOOK_SECRET");
  const service = serviceKey();
  const url = Deno.env.get("SUPABASE_URL");
  if (!secret || !service || !url) return json({ error: "Webhook is not configured" }, 503);

  const raw = await req.text();
  if (raw.length > 256_000) return json({ error: "Payload too large" }, 413);
  const signature = req.headers.get("Paddle-Signature") ?? "";
  if (!await verifySignature(raw, signature, secret)) return json({ error: "Invalid webhook signature" }, 401);

  let event: any;
  try { event = JSON.parse(raw); } catch { return json({ error: "Invalid JSON" }, 400); }
  if (!event?.event_id || !event?.event_type || !event?.data) return json({ error: "Invalid event envelope" }, 400);

  const admin = createClient(url, service, { auth: { persistSession: false } });
  const data = event.data;
  const eventType = String(event.event_type);
  const subscriptionId = data.id?.startsWith("sub_") ? data.id : data.subscription_id;
  const custom = data.custom_data ?? {};
  const userId = custom.nexora_user_id;
  const planCode = custom.nexora_plan_code;
  const interval = custom.nexora_billing_interval === "year" ? "year" : "month";

  if (subscriptionId && userId && ["subscription.created", "subscription.updated", "subscription.activated", "subscription.trialing", "subscription.past_due", "subscription.paused", "subscription.canceled"].includes(eventType)) {
    const statusMap: Record<string, string> = {
      "subscription.created": data.status ?? "pending",
      "subscription.updated": data.status ?? "active",
      "subscription.activated": "active",
      "subscription.trialing": "trialing",
      "subscription.past_due": "past_due",
      "subscription.paused": "paused",
      "subscription.canceled": "canceled",
    };
    const item = Array.isArray(data.items) ? data.items[0] : null;
    const priceId = item?.price?.id ?? item?.price_id ?? null;
    const row = {
      user_id: userId,
      provider: "paddle",
      provider_customer_id: data.customer_id ?? null,
      provider_subscription_id: subscriptionId,
      provider_price_id: priceId,
      plan_code: ["starter", "professional", "business", "enterprise"].includes(planCode) ? planCode : "starter",
      status: statusMap[eventType] ?? "pending",
      currency: data.currency_code ?? null,
      amount_minor: null,
      interval,
      current_period_start: data.current_billing_period?.starts_at ?? null,
      current_period_end: data.current_billing_period?.ends_at ?? null,
      cancel_at_period_end: Boolean(data.scheduled_change?.action === "cancel"),
      updated_at: new Date().toISOString(),
    };
    const { error } = await admin.from("nexora_subscriptions").upsert(row, { onConflict: "provider,provider_subscription_id" });
    if (error) {
      console.error("Subscription sync failed", error.message);
      return json({ error: "Subscription sync failed" }, 500);
    }
  }

  const { error: eventError } = await admin.from("nexora_billing_events").insert({
    provider: "paddle",
    provider_event_id: String(event.event_id),
    event_type: eventType,
    payload_summary: { occurred_at: event.occurred_at ?? null, subscription_id: subscriptionId ?? null },
  });
  if (eventError && !String(eventError.code) === "23505") {
    console.error("Billing event ledger write failed", eventError.message);
    return json({ error: "Event ledger write failed" }, 500);
  }
  if (eventError && eventError.code !== "23505") {
    console.error("Billing event ledger write failed", eventError.message);
    return json({ error: "Event ledger write failed" }, 500);
  }
  return json({ received: true });
});
