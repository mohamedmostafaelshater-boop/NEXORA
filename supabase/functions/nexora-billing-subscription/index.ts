import { createClient } from "npm:@supabase/supabase-js@2.57.0";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Content-Type": "application/json",
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: cors });

function publishableKey(): string | undefined {
  const direct = Deno.env.get("SUPABASE_ANON_KEY");
  if (direct) return direct;
  try {
    const keys = JSON.parse(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS") ?? "{}");
    return keys.default ?? Object.values(keys)[0] as string | undefined;
  } catch { return undefined; }
}
function serviceKey(): string | undefined {
  const direct = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (direct) return direct;
  try {
    const keys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") ?? "{}");
    return keys.default ?? Object.values(keys)[0] as string | undefined;
  } catch { return undefined; }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "GET") return json({ error: "Method not allowed" }, 405);

  const authorization = req.headers.get("Authorization");
  if (!authorization?.startsWith("Bearer ")) return json({ error: "Authentication required" }, 401);

  const url = Deno.env.get("SUPABASE_URL");
  const anon = publishableKey();
  const service = serviceKey();
  if (!url || !anon || !service) return json({ error: "Billing service is not configured" }, 503);

  const userClient = createClient(url, anon, {
    global: { headers: { Authorization: authorization } },
    auth: { persistSession: false },
  });
  const { data: { user }, error: authError } = await userClient.auth.getUser();
  if (authError || !user) return json({ error: "Invalid session" }, 401);

  const admin = createClient(url, service, { auth: { persistSession: false } });
  const { data: subscription, error } = await admin
    .from("nexora_subscriptions")
    .select("id,provider,provider_customer_id,provider_subscription_id,provider_price_id,plan_code,status,currency,amount_minor,interval,current_period_start,current_period_end,cancel_at_period_end,created_at,updated_at")
    .eq("user_id", user.id)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (error) {
    console.error("Subscription lookup failed", error.message);
    return json({ error: "Could not load subscription" }, 500);
  }
  if (!subscription) return json({ subscription: null, provider_sync: "not_applicable" });

  if (subscription.provider !== "paddle" || !subscription.provider_subscription_id) {
    return json({ subscription, provider_sync: "not_applicable" });
  }

  const paddleKey = Deno.env.get("PADDLE_API_KEY");
  if (!paddleKey) return json({ subscription, provider_sync: "not_configured" });

  const sandbox = Deno.env.get("PADDLE_ENV") !== "live";
  const apiBase = sandbox ? "https://sandbox-api.paddle.com" : "https://api.paddle.com";
  const response = await fetch(apiBase + "/subscriptions/" + encodeURIComponent(subscription.provider_subscription_id), {
    method: "GET",
    headers: { Authorization: "Bearer " + paddleKey, "Content-Type": "application/json" },
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload?.data) {
    console.error("Paddle subscription lookup failed", response.status);
    return json({ subscription, provider_sync: "unavailable" });
  }

  const provider = payload.data;
  return json({
    subscription,
    provider_sync: "ok",
    provider_subscription: {
      id: provider.id,
      status: provider.status,
      next_billed_at: provider.next_billed_at ?? null,
      current_billing_period: provider.current_billing_period ?? null,
      scheduled_change: provider.scheduled_change ?? null,
      collection_mode: provider.collection_mode ?? null,
      items: Array.isArray(provider.items) ? provider.items.map((item: any) => ({
        price_id: item?.price?.id ?? null,
        product_name: item?.price?.name ?? item?.price?.product?.name ?? null,
        quantity: item?.quantity ?? null,
      })) : [],
    },
  });
});
