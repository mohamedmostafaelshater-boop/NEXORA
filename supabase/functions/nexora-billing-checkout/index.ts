import { createClient } from "npm:@supabase/supabase-js@2.57.0";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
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
function secretKey(): string | undefined {
  const direct = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (direct) return direct;
  try {
    const keys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") ?? "{}");
    return keys.default ?? Object.values(keys)[0] as string | undefined;
  } catch { return undefined; }
}

const plans: Record<string, { env: string; label: string }> = {
  starter: { env: "PADDLE_PRICE_STARTER", label: "Starter" },
  professional: { env: "PADDLE_PRICE_PROFESSIONAL", label: "Professional" },
  business: { env: "PADDLE_PRICE_BUSINESS", label: "Business" },
  enterprise: { env: "PADDLE_PRICE_ENTERPRISE", label: "Enterprise" },
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  const authorization = req.headers.get("Authorization");
  if (!authorization?.startsWith("Bearer ")) return json({ error: "Authentication required" }, 401);

  const url = Deno.env.get("SUPABASE_URL");
  const anon = publishableKey();
  const service = secretKey();
  if (!url || !anon || !service) return json({ error: "Billing service is not configured" }, 503);

  const userClient = createClient(url, anon, { global: { headers: { Authorization: authorization } }, auth: { persistSession: false } });
  const { data: { user }, error: authError } = await userClient.auth.getUser();
  if (authError || !user) return json({ error: "Invalid session" }, 401);

  let body: { plan_code?: string; interval?: string };
  try { body = await req.json(); } catch { return json({ error: "Invalid JSON body" }, 400); }
  const planCode = body.plan_code ?? "";
  const interval = body.interval === "year" ? "year" : "month";
  const plan = plans[planCode];
  if (!plan) return json({ error: "Unknown plan" }, 400);

  const priceEnv = Deno.env.get(plan.env + (interval === "year" ? "_YEAR" : "_MONTH"));
  if (!priceEnv) return json({ error: "Plan price is not configured yet", plan_code: planCode, interval }, 503);
  if (!/^pri_[a-z0-9]{26}$/.test(priceEnv)) return json({ error: "Invalid configured Paddle price ID" }, 500);

  const paddleKey = Deno.env.get("PADDLE_API_KEY");
  if (!paddleKey) return json({ error: "Paddle API key is not configured" }, 503);
  const sandbox = Deno.env.get("PADDLE_ENV") !== "live";
  const apiBase = sandbox ? "https://sandbox-api.paddle.com" : "https://api.paddle.com";

  const transactionResponse = await fetch(apiBase + "/transactions", {
    method: "POST",
    headers: { Authorization: "Bearer " + paddleKey, "Content-Type": "application/json" },
    body: JSON.stringify({
      collection_mode: "automatic",
      items: [{ price_id: priceEnv, quantity: 1 }],
      custom_data: { nexora_user_id: user.id, nexora_plan_code: planCode, nexora_billing_interval: interval },
    }),
  });

  const transaction = await transactionResponse.json().catch(() => ({}));
  if (!transactionResponse.ok) {
    console.error("Paddle transaction creation failed", transactionResponse.status);
    return json({ error: "Payment provider could not create checkout", provider_status: transactionResponse.status }, 502);
  }
  const checkoutUrl = transaction?.data?.checkout?.url;
  const transactionId = transaction?.data?.id;
  if (typeof checkoutUrl !== "string" || !checkoutUrl.startsWith("https://") || typeof transactionId !== "string") {
    return json({ error: "Payment provider did not return a valid checkout URL" }, 502);
  }

  const admin = createClient(url, service, { auth: { persistSession: false } });
  const { error: saveError } = await admin.from("nexora_subscriptions").insert({
    user_id: user.id,
    provider: "paddle",
    provider_price_id: priceEnv,
    plan_code: planCode,
    status: "pending",
    interval,
  });
  if (saveError) {
    console.error("Could not create pending billing record", saveError.message);
    return json({ error: "Could not initialize subscription record" }, 500);
  }

  return json({ checkout_url: checkoutUrl, transaction_id: transactionId, plan_code: planCode, interval });
});
