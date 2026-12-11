-- Lightweight PostgreSQL integration test for the reconstructed schema and RLS policies.
-- Run after applying all files in supabase/migrations/ to a clean local PostgreSQL database.

begin;

insert into auth.users (id) values
  ('11111111-1111-4111-8111-111111111111'),
  ('22222222-2222-4222-8222-222222222222');

set local role authenticated;
select set_config('request.jwt.claim.sub', '11111111-1111-4111-8111-111111111111', true);

insert into public.workspaces (owner_user_id, name)
values ('11111111-1111-4111-8111-111111111111', 'Owner A workspace');

insert into public.audit_events (owner_user_id, workspace_id, action)
select '11111111-1111-4111-8111-111111111111', id, 'test.created'
from public.workspaces
where name = 'Owner A workspace';

do $$
declare
  affected integer;
begin
  update public.audit_events
     set action = 'test.tampered'
   where action = 'test.created';
  get diagnostics affected = row_count;
  if affected <> 0 then
    raise exception 'Audit event UPDATE must be blocked by RLS';
  end if;

  delete from public.audit_events where action = 'test.created';
  get diagnostics affected = row_count;
  if affected <> 0 then
    raise exception 'Audit event DELETE must be blocked by RLS';
  end if;
end
$$;

select set_config('request.jwt.claim.sub', '22222222-2222-4222-8222-222222222222', true);

do $$
declare
  owner_a_workspace uuid;
  visible_count integer;
begin
  select id into owner_a_workspace
    from public.workspaces
   where name = 'Owner A workspace';

  if owner_a_workspace is not null then
    raise exception 'Cross-user workspace read unexpectedly succeeded';
  end if;

  select count(*) into visible_count from public.audit_events;
  if visible_count <> 0 then
    raise exception 'Cross-user audit read unexpectedly succeeded';
  end if;

  begin
    insert into public.workspaces (owner_user_id, name)
    values ('11111111-1111-4111-8111-111111111111', 'Forged workspace');
    raise exception 'Cross-user workspace insert unexpectedly succeeded';
  exception when insufficient_privilege then
    null;
  end;

  begin
    insert into public.ai_assets (owner_user_id, workspace_id, name)
    values (
      '22222222-2222-4222-8222-222222222222',
      '33333333-3333-4333-8333-333333333333',
      'Cross-workspace asset'
    );
    raise exception 'Cross-workspace asset insert unexpectedly succeeded';
  exception when insufficient_privilege then
    null;
  end;
end
$$;

rollback;
