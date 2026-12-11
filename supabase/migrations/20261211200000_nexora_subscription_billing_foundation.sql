-- NEXORA subscription billing foundation
-- Server-managed subscription entitlements and webhook idempotency ledger.
create table public.nexora_subscriptions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  provider text not null check (provider in ('paddle','paymob')),
  provider_customer_id text,
  provider_subscription_id text,
  provider_price_id text,
  plan_code text not null check (plan_code in ('starter','professional','business','enterprise')),
  status text not null default 'pending' check (status in ('pending','trialing','active','past_due','paused','canceled','expired')),
  currency text,
  amount_minor bigint,
  interval text not null default 'month' check (interval in ('month','year')),
  current_period_start timestamptz,
  current_period_end timestamptz,
  cancel_at_period_end boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(provider, provider_subscription_id)
);
create index nexora_subscriptions_user_status_idx on public.nexora_subscriptions(user_id, status);
create table public.nexora_billing_events (
  id uuid primary key default gen_random_uuid(),
  provider text not null check (provider in ('paddle','paymob')),
  provider_event_id text not null,
  event_type text not null,
  processed_at timestamptz not null default now(),
  payload_summary jsonb not null default '{}'::jsonb,
  unique(provider, provider_event_id)
);
alter table public.nexora_subscriptions enable row level security;
alter table public.nexora_billing_events enable row level security;
revoke all on public.nexora_subscriptions from anon, authenticated;
grant select on public.nexora_subscriptions to authenticated;
create policy nexora_subscriptions_owner_select on public.nexora_subscriptions for select to authenticated using ((select auth.uid()) = user_id);
revoke all on public.nexora_billing_events from anon, authenticated;
