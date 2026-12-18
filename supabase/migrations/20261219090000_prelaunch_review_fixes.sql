-- Fixes from the pre-launch security review (docs/review/report.md), one section per finding.
-- A new migration instead of an edited one: the vulnerable version may already be deployed.

-- ---------------------------------------------------------------------------------------------
-- F-03: set_member_role() checks the caller, has a fixed search_path and is not callable by anon
-- ---------------------------------------------------------------------------------------------

create or replace function public.set_member_role(p_org uuid, p_user uuid, p_role public.org_role)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not private.has_role(p_org, '{owner}') then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  if p_user = (select auth.uid()) then
    raise exception 'cannot_change_own_role' using errcode = '42501';
  end if;
  if p_role = 'owner' then
    raise exception 'invalid_role' using errcode = '22023';
  end if;
  update public.memberships set role = p_role where org_id = p_org and user_id = p_user;
  if not found then
    raise exception 'not_a_member' using errcode = 'P0002';
  end if;
end;
$$;

revoke all on function public.set_member_role(uuid, uuid, public.org_role) from public, anon, authenticated;
grant execute on function public.set_member_role(uuid, uuid, public.org_role) to authenticated;

-- The sign-up trigger is not an API function.
revoke all on function public.handle_new_user() from public, anon, authenticated;

-- ---------------------------------------------------------------------------------------------
-- F-04: profiles are visible to their owner and to people who share an organization with them
-- ---------------------------------------------------------------------------------------------

create function private.shares_org(p_user uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.memberships mine
    join public.memberships theirs on theirs.org_id = mine.org_id
    where mine.user_id = (select auth.uid()) and theirs.user_id = p_user
  );
$$;
revoke all on function private.shares_org(uuid) from public;
grant execute on function private.shares_org(uuid) to authenticated;

drop policy "Public profiles are viewable by everyone." on public.profiles;
drop policy "Users can update their own profile." on public.profiles;
revoke all on table public.profiles from anon, authenticated;
grant select on table public.profiles to authenticated;
grant update (full_name, avatar_url, updated_at) on table public.profiles to authenticated;

create policy "own profile and co-members' profiles" on public.profiles
  for select to authenticated
  using (user_id = (select auth.uid()) or (select private.shares_org(user_id)));
create policy "users update their own profile" on public.profiles
  for update to authenticated
  using (user_id = (select auth.uid()))
  with check (user_id = (select auth.uid()));

-- ---------------------------------------------------------------------------------------------
-- F-05: support tickets get Row Level Security and the minimum grants
-- ---------------------------------------------------------------------------------------------

alter table public.support_tickets enable row level security;
revoke all on table public.support_tickets from anon, authenticated;
revoke all on sequence public.support_tickets_id_seq from anon, authenticated;
grant select on table public.support_tickets to authenticated;
grant insert (user_id, email, subject, message) on table public.support_tickets to authenticated;
grant usage on sequence public.support_tickets_id_seq to authenticated;

create policy "users read their own tickets" on public.support_tickets
  for select to authenticated
  using (user_id = (select auth.uid()));
create policy "users open tickets as themselves" on public.support_tickets
  for insert to authenticated
  with check (user_id = (select auth.uid()) and email = (select auth.jwt() ->> 'email'));

-- ---------------------------------------------------------------------------------------------
-- F-07: attachments live in a private bucket; access follows organization membership.
-- Object names are <org id>/<note id>/<file name>.
-- ---------------------------------------------------------------------------------------------

create function private.attachment_org(p_name text)
returns uuid
language sql
immutable
set search_path = ''
as $$
  select case
    when split_part(p_name, '/', 1) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    then split_part(p_name, '/', 1)::uuid
  end;
$$;
revoke all on function private.attachment_org(text) from public;
grant execute on function private.attachment_org(text) to authenticated;

update storage.buckets set public = false where id = 'attachments';
drop policy "Attachments are listable" on storage.objects;

create policy "members read their organization's attachments" on storage.objects
  for select to authenticated
  using (bucket_id = 'attachments' and (select private.is_member(private.attachment_org(name))));
create policy "members attach files to their organization's notes" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'attachments'
    and (select private.is_member(private.attachment_org(name)))
    and exists (
      select 1 from public.notes n
      where n.org_id = private.attachment_org(name) and n.id::text = split_part(name, '/', 2)
    )
  );
