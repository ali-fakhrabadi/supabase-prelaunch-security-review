-- Pre-launch features added on top of the starter in the week before launch:
-- member profiles, a support form, role changes from the members page and note attachments.
--
-- DELIBERATELY VULNERABLE. This migration is the "before" state of the security review in
-- docs/review/. Each flaw is marked with its finding id; the fixes are in a later migration.

-- ---------------------------------------------------------------------------------------------
-- Profiles: names for the member list
-- ---------------------------------------------------------------------------------------------

create table public.profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  email text not null,
  full_name text,
  avatar_url text,
  updated_at timestamptz not null default now()
);
grant all on table public.profiles to anon, authenticated, service_role;
alter table public.profiles enable row level security;

-- [seeded flaw F-04] "The member list showed no names" - the policy that made it work.
create policy "Public profiles are viewable by everyone." on public.profiles
  for select using (true);
create policy "Users can update their own profile." on public.profiles
  for update to authenticated using ((select auth.uid()) = user_id);

create function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (user_id, email, full_name)
  values (new.id, new.email, new.raw_user_meta_data ->> 'full_name');
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

insert into public.profiles (user_id, email)
select u.id, u.email from auth.users u
on conflict (user_id) do nothing;

-- ---------------------------------------------------------------------------------------------
-- Support tickets: the "Contact support" form
-- ---------------------------------------------------------------------------------------------

-- [seeded flaw F-05] Created from the SQL editor without enabling Row Level Security.
create table public.support_tickets (
  id bigint generated always as identity primary key,
  user_id uuid default auth.uid() references auth.users (id) on delete set null,
  email text not null,
  subject text not null check (char_length(subject) between 1 and 200),
  message text not null check (char_length(message) <= 5000),
  status text not null default 'open',
  created_at timestamptz not null default now()
);
grant all on table public.support_tickets to anon, authenticated, service_role;
grant all on sequence public.support_tickets_id_seq to anon, authenticated, service_role;

-- ---------------------------------------------------------------------------------------------
-- Role changes from the members page
-- ---------------------------------------------------------------------------------------------

-- [seeded flaw F-03] The memberships update policy blocked admins, so the change runs as the
-- table owner. Also used by the invitation flow, hence the upsert.
create function public.set_member_role(p_org uuid, p_user uuid, p_role public.org_role)
returns void
language plpgsql
security definer
as $$
begin
  insert into public.memberships (org_id, user_id, role)
  values (p_org, p_user, p_role)
  on conflict (org_id, user_id) do update set role = excluded.role;
end;
$$;

-- ---------------------------------------------------------------------------------------------
-- Note attachments (Supabase Storage)
-- ---------------------------------------------------------------------------------------------

-- [seeded flaw F-07] Public bucket, so the note page can link files without signed URLs.
insert into storage.buckets (id, name, public)
values ('attachments', 'attachments', true)
on conflict (id) do nothing;

create policy "Attachments are listable" on storage.objects
  for select using (bucket_id = 'attachments');
