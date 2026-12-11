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
  if (!timestamp || !signatures.length || !/^\\d+$/.test(timestamp)) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(timestamp + ":" + raw));
  const expected = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
  return signatures.some((s) => safeEqual(expected, s));
}

const validPlans = ["starter", "professional", "business", "enterprise"];
const validIntervals = ["month", "year"];
function planFromPrice(priceId: string | null): { plan: string; interval: string } | null {
  if (!priceId) return null;
  for (const plan of validPlans) {
    for (const interval of validIntervals) {
      const configured = Deno.env.get(`PADDLE_PRICE_${plan.toUpperCase()}_${interval.toUpperCase()}`);
      if (configured && configured === priceId) return { plan, interval };
    }
  }
  return null;
}
function uuidOrNull(value: unknown): string | null {
  if (typeof value !== "string") return null;
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value) ? value : null;
}
function isoOrNull(value: unknown): string | null {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value))) return null;
  return new Date(value).toISOString();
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
  if (typeof event?.event_id !== "string" || typeof event?.event_type !== "string" ||
      typeof event?.occurred_at !== "string" || !event?.data || !Number.isFinite(Date.parse(event.occurred_at))) {
    return json({ error: "Invalid event envelope" }, 400);
  }

  const data = event.data;
  const eventType = event.event_type;
  const isTransaction = typeof data.id === "string" && data.id.startsWith("txn_");
  const subscriptionId = typeof data.id === "string" && data.id.startsWith("sub_")
    ? data.id
    : (typeof data.subscription_id === "string" ? data.subscription_id : null);
  const transactionId = isTransaction
    ? data.id
    : (typeof data.transaction_id === "string" ? data.transaction_id : null);

  const custom = data.custom_data && typeof data.custom_data === "object" ? data.custom_data : {};
  const userId = uuidOrNull(custom.nexora_user_id);
  const item = Array.isArray(data.items) ? data.items[0] : null;
  const priceId = item?.price?.id ?? item?.price_id ?? null;
  const pricePlan = planFromPrice(typeof priceId === "string" ? priceId : null);
  const customPlan = validPlans.includes(custom.nexora_plan_code) ? custom.nexora_plan_code : null;
  const customInterval = validIntervals.includes(custom.nexora_billing_interval) ? custom.nexora_billing_interval : null;
  const cycleInterval = item?.price?.billing_cycle?.interval;
  const interval = customInterval ?? (validIntervals.includes(cycleInterval) ? cycleInterval : pricePlan?.interval ?? null);
  const planCode = pricePlan?.plan ?? customPlan;

  const statusMap: Record<string, string> = {
    "subscription.created": data.status,
    "subscription.updated": data.status,
    "subscription.activated": "active",
    "subscription.trialing": "trialing",
    "subscription.past_due": "past_due",
    "subscription.paused": "paused",
    "subscription.resumed": "active",
    "subscription.canceled": "canceled",
  };
  const subscriptionEvents = new Set(Object.keys(statusMap));
  let status: string | null = null;
  if (subscriptionEvents.has(eventType)) {
    const candidate = statusMap[eventType];
    if (["pending", "trialing", "active", "past_due", "paused", "canceled", "expired"].includes(candidate)) status = candidate;
  }

  const admin = createClient(url, service, { auth: { persistSession: false } });
  const { data: result, error } = await admin.rpc("nexora_process_paddle_event", {
    p_event_id: event.event_id,
    p_event_type: eventType,
    p_occurred_at: new Date(event.occurred_at).toISOString(),
    p_transaction_id: transactionId,
    p_subscription_id: subscriptionId,
    p_user_id: userId,
    p_plan_code: planCode,
    p_interval: interval,
    p_price_id: typeof priceId === "string" ? priceId : null,
    p_customer_id: typeof data.customer_id === "string" ? data.customer_id : null,
    p_status: status,
    p_currency: typeof data.currency_code === "string" ? data.currency_code : null,
    p_period_start: isoOrNull(data.current_billing_period?.starts_at),
    p_period_end: isoOrNull(data.current_billing_period?.ends_at),
    p_cancel_at_period_end: data.scheduled_change?.action === "cancel",
  });
  if (error) {
    console.error("Paddle event processing failed", error.message);
    return json({ error: "Event processing failed; Paddle may retry delivery" }, 500);
  }
  return json(result ?? { received: true });
});
