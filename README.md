# NEXORA — AI Security & Governance MVP

NEXORA is an early-stage MVP for registering AI assets, running rule-based text risk assessments, managing workspace guardrail policies, and evaluating requests through an authenticated policy gateway.

## Current deployment snapshot

Recovered from the live Supabase project on 2026-12-12.

| Edge Function | Deployed version | JWT verification |
|---|---:|---|
| `nexora-app` | 11 | Disabled (the app serves the public sign-in page; Supabase Auth protects user data) |
| `nexora-scan` | 5 | Required |
| `nexora-gateway` | 2 | Required |
| `nexora-billing-checkout` | 2 | Required |
| `nexora-billing-webhook` | 4 | Disabled (Paddle HMAC verified in handler) |
| `nexora-billing-subscription` | 1 | Required |

Supabase project reference: `weewjkhkdsigyalpfafq`  
Region: Frankfurt (`eu-central-1`)

## Repository contents

- `supabase/functions/nexora-app/index.ts` — single-page web application and Supabase Auth client.
- `supabase/functions/nexora-scan/index.ts` — authenticated scanner endpoint.
- `supabase/functions/nexora-scan/engine.js` — rule-based assessment engine.
- `supabase/functions/nexora-gateway/index.ts` — authenticated policy gateway and audit metadata writer.
- `supabase/functions/nexora-gateway/engine.js` — gateway evaluation rules.
- `supabase/functions/nexora-scan/engine_test.ts` and `supabase/functions/nexora-gateway/engine_test.ts` — initial Deno regression tests.

These function files are copied from the currently deployed Supabase function source. They are a source recovery snapshot, not a claim that a full local build or end-to-end test has passed.

## Local test commands

Run the rule-engine tests with Deno:

```bash
deno test supabase/functions/nexora-scan/engine_test.ts
deno test supabase/functions/nexora-gateway/engine_test.ts
```

These test files have been added to the repository. GitHub Actions run #1 completed successfully: **8 rule-engine tests passed, 0 failed** (5 scanner tests and 3 gateway tests). GitHub Actions run #2 completed successfully: **8 rule-engine tests passed** and the PostgreSQL 17 integration job successfully applied all three migrations and verified workspace isolation plus audit-log append-only behavior. This validates the reconstructed schema on a clean PostgreSQL instance, but does not validate the live authenticated HTTP flow.

## Recent application updates

- `nexora-app` v11 adds a workspace selector, scopes findings to the selected workspace, supports enabling/disabling governance policies, exports findings as CSV, and passes automated browser-script syntax and UI smoke tests.
- `nexora-scan` v5 now supplies the required finding description when persisting rule-engine findings, fixing a database constraint failure when a scan detects risks.
- These changes are deployed and source-synced to this repository. Automated app smoke tests now verify core UI controls, workspace-scoped findings, policy controls, and browser-script syntax. Authenticated runtime validation remains pending because no test user exists in the live project.

## Important product limitations

- The scanner uses pattern/rule matching; it is not a live model penetration test.
- The gateway currently evaluates policy and returns allow/block. It does **not** forward input to an LLM.
- Input text is not intentionally retained by the gateway; audit events contain decision metadata.
- This MVP is not a compliance certification or an enterprise-ready security guarantee.
- Runtime testing with a real authenticated test user and workspace is still required.

## Security notes

- Never commit Supabase `service_role` keys, secret keys, access tokens, or user credentials.
- The web app uses a public publishable key. Public keys are intended for browser use; authorization must remain enforced by Auth and RLS.
- Keep `nexora-scan` and `nexora-gateway` JWT verification enabled.
- Review CORS allowlists, rate limiting, request-body limits, and audit-write handling before any public pilot.

## Database

The live database migration history contains eight entries, including the baseline schema/RLS migration, audit-event hardening, public-role privilege revocation, subscription billing foundation, Paddle webhook idempotency/ordering, subscription mapping, and billing mapping indexes. The original baseline SQL was not exposed by the migration-list endpoint, so it was reconstructed from the live PostgreSQL catalog; it is an equivalent schema snapshot, not a byte-for-byte recovery of the original SQL. The latest hardening migration revokes direct table and sequence privileges from the `anon` role. A live privilege check confirmed that all seven public tables still have RLS enabled, `anon` has no direct SELECT/INSERT privilege, and `authenticated` retains required SELECT access.

## Next steps

1. Validate the reconstructed migrations on a clean development database.
2. Run authenticated runtime tests for login, workspace isolation, scanner, gateway, and audit writes.
3. Add rate limiting, request-body limits, and review audit logging failure behavior.
4. Add an LLM provider adapter only after input/output guardrails and secret handling are designed and tested.

## Subscription billing (Paddle integration scaffold)

NEXORA now includes a customer billing screen and a server-side Paddle checkout/webhook foundation.

### Deployed endpoints

- `nexora-billing-checkout` — authenticated Edge Function. Accepts `plan_code` (`starter`, `professional`, `business`) and `interval` (`month` or `year`), then creates an automatically collected Paddle transaction and returns its hosted checkout URL.
- `nexora-billing-webhook` — public webhook endpoint that verifies the Paddle-Signature HMAC, rejects stale signatures, maps transaction metadata to subscriptions, and calls an atomic database function for event deduplication and ordered subscription updates.
- `nexora-billing-subscription` — authenticated read endpoint. It verifies the caller's Supabase session, loads only that user's latest subscription, and (when configured) fetches the current provider status and billing period from Paddle's server API. It returns a minimal provider response and never exposes the Paddle API key.
- `nexora-app` — includes the Billing tab. The Billing tab now calls the authenticated provider-sync endpoint and displays Paddle's current status and billing-period information when available.

### Required Supabase Edge Function secrets

Set these in Supabase Dashboard → Edge Functions → Secrets. Never commit them to GitHub or expose them in browser code.

- `PADDLE_ENV`: `sandbox` for testing (default) or `live` after merchant approval.
- `PADDLE_API_KEY`: server-side Paddle API key.
- `PADDLE_WEBHOOK_SECRET`: endpoint secret generated by Paddle for the notification destination.
- `PADDLE_PRICE_STARTER_MONTH`, `PADDLE_PRICE_STARTER_YEAR`
- `PADDLE_PRICE_PROFESSIONAL_MONTH`, `PADDLE_PRICE_PROFESSIONAL_YEAR`
- `PADDLE_PRICE_BUSINESS_MONTH`, `PADDLE_PRICE_BUSINESS_YEAR`

Each price value must be an existing Paddle recurring price ID (`pri_...`) for the matching plan and billing interval. Configure Paddle products/prices as SaaS subscriptions and approve the NEXORA checkout domain before testing checkout.

### Paddle notification destination

Set the notification URL to:

`https://weewjkhkdsigyalpfafq.supabase.co/functions/v1/nexora-billing-webhook`

Subscribe to at least:
- `transaction.created` (captures the initial transaction-to-user/plan mapping)
- `subscription.created`
- `subscription.updated`
- `subscription.activated`
- `subscription.trialing`
- `subscription.past_due`
- `subscription.paused`
- `subscription.canceled`
- `subscription.resumed`

### Database and limitations

- `nexora_subscriptions`: server-managed subscription state; authenticated users can only read their own rows.
- `nexora_billing_events`: server-only event ledger with a unique provider/event ID. Event claim and subscription state changes run atomically through `nexora_process_paddle_event`; repeated event IDs are ignored, and older `occurred_at` snapshots cannot overwrite newer subscription state.
- `nexora_billing_transaction_links` and `nexora_billing_subscription_links`: server-only mappings used to safely connect Paddle transaction/subscription IDs to an authenticated NEXORA user and plan. These tables intentionally have no client policies; only the service role can access them.
- Payment is **not live-enabled** until Paddle merchant approval, product/price setup, secrets, notification destination, and end-to-end sandbox tests are complete.
- Current checkout integration supports Paddle. Paymob is not yet wired into the checkout UI or webhook handler.
- The Billing page displays provider-synced status when Paddle credentials and a provider subscription ID are available; otherwise it clearly shows the saved status or configuration limitation. Plan-based feature/usage enforcement and self-service cancellation/customer portal are still pending.
- Do not treat a successful checkout redirect as proof of payment. Only verified provider webhooks may activate an entitlement.
