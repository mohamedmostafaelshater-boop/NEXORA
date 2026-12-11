-- Prevent authenticated users from editing or deleting audit history.
drop policy if exists audit_events_owner_all on public.audit_events;

create policy audit_events_owner_select
on public.audit_events
for select
to authenticated
using (
  auth.uid() = owner_user_id
);

create policy audit_events_owner_insert
on public.audit_events
for insert
to authenticated
with check (
  auth.uid() = owner_user_id
  and (
    workspace_id is null
    or exists (
      select 1
      from public.workspaces w
      where w.id = audit_events.workspace_id
        and w.owner_user_id = auth.uid()
    )
  )
);
