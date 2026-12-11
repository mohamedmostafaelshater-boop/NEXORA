-- Reconstructed schema baseline from the live PostgreSQL catalog.
-- This is an equivalent schema snapshot, not the unavailable original migration text.
-- Verified against the deployed project on 2026-12-11.

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.workspaces (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 120),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.ai_assets (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id) on delete cascade,
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 160),
  provider text,
  model_name text,
  endpoint_url text,
  environment text not null default 'development'
    check (environment in ('development','staging','production')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint ai_assets_id_owner_user_id_key unique (id, owner_user_id)
);

create table public.scans (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id) on delete cascade,
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  asset_id uuid,
  scan_type text not null default 'baseline'
    check (scan_type in ('baseline','prompt_injection','jailbreak','data_leakage','toxicity','custom')),
  status text not null default 'queued'
    check (status in ('queued','running','completed','failed','cancelled')),
  risk_score numeric check (risk_score between 0 and 100),
  summary jsonb not null default '{}'::jsonb,
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  constraint scans_id_owner_unique unique (id, owner_user_id),
  constraint scans_asset_owner_fk
    foreign key (asset_id, owner_user_id)
    references public.ai_assets(id, owner_user_id)
    on delete set null (asset_id)
);

create table public.findings (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id) on delete cascade,
  scan_id uuid not null,
  category text not null,
  severity text not null check (severity in ('critical','high','medium','low','info')),
  title text not null,
  description text not null,
  evidence jsonb not null default '{}'::jsonb,
  remediation text,
  status text not null default 'open'
    check (status in ('open','accepted','fixed','false_positive')),
  created_at timestamptz not null default now(),
  constraint findings_scan_owner_fk
    foreign key (scan_id, owner_user_id)
    references public.scans(id, owner_user_id)
    on delete cascade
);

create table public.guardrail_policies (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id) on delete cascade,
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 120),
  description text,
  rules jsonb not null default '{}'::jsonb,
  enabled boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.audit_events (
  id uuid primary key default gen_random_uuid(),
  owner_user_id uuid not null references auth.users(id) on delete cascade,
  workspace_id uuid references public.workspaces(id) on delete set null,
  action text not null,
  resource_type text,
  resource_id uuid,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

comment on table public.ai_assets is 'AI systems registered for security assessment and governance.';
comment on table public.scans is 'Persisted security assessment metadata; submitted text is not stored.';
comment on table public.findings is 'Security findings produced by assessment engines.';
comment on table public.guardrail_policies is 'Workspace governance and runtime policy definitions.';
comment on table public.audit_events is 'Security-relevant user and system activity.';

create index workspaces_owner_idx on public.workspaces(owner_user_id);
create index ai_assets_owner_workspace_idx on public.ai_assets(owner_user_id, workspace_id);
create index ai_assets_workspace_idx on public.ai_assets(workspace_id);
create index scans_owner_workspace_created_idx on public.scans(owner_user_id, workspace_id, created_at desc);
create index scans_workspace_idx on public.scans(workspace_id);
create index scans_asset_owner_idx on public.scans(asset_id, owner_user_id);
create index findings_owner_scan_idx on public.findings(owner_user_id, scan_id);
create index findings_scan_idx on public.findings(scan_id);
create index findings_scan_owner_idx on public.findings(scan_id, owner_user_id);
create index guardrail_policies_owner_workspace_idx on public.guardrail_policies(owner_user_id, workspace_id);
create index guardrail_policies_workspace_idx on public.guardrail_policies(workspace_id);
create index audit_events_owner_created_idx on public.audit_events(owner_user_id, created_at desc);
create index audit_events_workspace_idx on public.audit_events(workspace_id);

alter table public.profiles enable row level security;
alter table public.workspaces enable row level security;
alter table public.ai_assets enable row level security;
alter table public.scans enable row level security;
alter table public.findings enable row level security;
alter table public.guardrail_policies enable row level security;
alter table public.audit_events enable row level security;

create policy profiles_select_own on public.profiles
for select to authenticated using ((select auth.uid()) = id);
create policy profiles_insert_own on public.profiles
for insert to authenticated with check ((select auth.uid()) = id);
create policy profiles_update_own on public.profiles
for update to authenticated using ((select auth.uid()) = id)
with check ((select auth.uid()) = id);

create policy workspaces_owner_all on public.workspaces
for all to authenticated using ((select auth.uid()) = owner_user_id)
with check ((select auth.uid()) = owner_user_id);

create policy ai_assets_owner_all on public.ai_assets
for all to authenticated using ((select auth.uid()) = owner_user_id)
with check (
  (select auth.uid()) = owner_user_id
  and exists (
    select 1 from public.workspaces w
    where w.id = ai_assets.workspace_id
      and w.owner_user_id = (select auth.uid())
  )
);

create policy scans_owner_all on public.scans
for all to authenticated using ((select auth.uid()) = owner_user_id)
with check (
  (select auth.uid()) = owner_user_id
  and exists (
    select 1 from public.workspaces w
    where w.id = scans.workspace_id
      and w.owner_user_id = (select auth.uid())
  )
  and (
    asset_id is null
    or exists (
      select 1 from public.ai_assets a
      where a.id = scans.asset_id
        and a.owner_user_id = (select auth.uid())
    )
  )
);

create policy findings_owner_all on public.findings
for all to authenticated using ((select auth.uid()) = owner_user_id)
with check (
  (select auth.uid()) = owner_user_id
  and exists (
    select 1 from public.scans s
    where s.id = findings.scan_id
      and s.owner_user_id = (select auth.uid())
  )
);

create policy guardrail_policies_owner_all on public.guardrail_policies
for all to authenticated using ((select auth.uid()) = owner_user_id)
with check (
  (select auth.uid()) = owner_user_id
  and exists (
    select 1 from public.workspaces w
    where w.id = guardrail_policies.workspace_id
      and w.owner_user_id = (select auth.uid())
  )
);

-- The original baseline policy is intentionally tightened by the next migration.
create policy audit_events_owner_all on public.audit_events
for all to authenticated using ((select auth.uid()) = owner_user_id)
with check (
  (select auth.uid()) = owner_user_id
  and (
    workspace_id is null
    or exists (
      select 1 from public.workspaces w
      where w.id = audit_events.workspace_id
        and w.owner_user_id = (select auth.uid())
    )
  )
);
