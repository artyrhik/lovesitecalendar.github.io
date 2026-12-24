-- Аня & Артур V10. Run once as the project owner in Supabase SQL Editor.
-- Before running, create two confirmed email/password users in Authentication > Users.
-- Replace only these two example addresses below with the actual users' addresses.
-- Do NOT put either user's password in this file or in index.html.
begin;

create schema if not exists aa_private;
revoke all on schema aa_private from public, anon, authenticated;

create table if not exists aa_private.members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null unique check (role in ('anya','artur'))
);
create table if not exists aa_private.presence (
  user_id uuid not null references aa_private.members(user_id) on delete cascade,
  tab_id uuid not null,
  visible boolean not null,
  last_seen timestamptz not null default now(),
  primary key (user_id,tab_id)
);
create table if not exists aa_private.gifts (
  id uuid primary key,
  sender_id uuid not null references aa_private.members(user_id) on delete cascade,
  recipient_id uuid not null references aa_private.members(user_id) on delete cascade,
  kind text not null check (kind in ('hug','kiss')),
  created_at timestamptz not null default now(),
  check (sender_id <> recipient_id)
);
create index if not exists aa_gifts_recipient_time on aa_private.gifts(recipient_id,created_at,id);
create index if not exists aa_gifts_sender_time on aa_private.gifts(sender_id,created_at);
create table if not exists aa_private.receipts (
  user_id uuid not null references aa_private.members(user_id) on delete cascade,
  device_id uuid not null,
  gift_id uuid not null references aa_private.gifts(id) on delete cascade,
  received_at timestamptz not null default now(),
  primary key (user_id,device_id,gift_id)
);
alter table aa_private.members enable row level security;
alter table aa_private.presence enable row level security;
alter table aa_private.gifts enable row level security;
alter table aa_private.receipts enable row level security;
revoke all on all tables in schema aa_private from public, anon, authenticated;

do $$
declare
  anya_email text := 'amelesko290@gmail.com';    -- ЗАМІНИ НА EMAIL АНІ
  artur_email text := 'artyrhik10@gmail.com';  -- ЗАМІНИ НА EMAIL АРТУРА
  anya_id uuid;
  artur_id uuid;
begin
  select id into anya_id from auth.users
    where lower(email)=lower(anya_email) and email_confirmed_at is not null;
  select id into artur_id from auth.users
    where lower(email)=lower(artur_email) and email_confirmed_at is not null;
  if anya_id is null or artur_id is null or anya_id=artur_id then
    raise exception 'First create and confirm two different Auth users, then replace both example emails.';
  end if;
  -- Non-destructive on rerun. Never silently reassign a role to a different account.
  insert into aa_private.members(user_id,role) values (anya_id,'anya'),(artur_id,'artur')
    on conflict do nothing;
  if not exists (select 1 from aa_private.members where user_id=anya_id and role='anya')
    or not exists (select 1 from aa_private.members where user_id=artur_id and role='artur') then
    raise exception 'Existing account mapping differs. Do not overwrite it without checking.';
  end if;
end $$;

-- Return identity from server-controlled membership, never from the HTML PIN/profile.
create or replace function public.aa_whoami()
returns text language plpgsql security definer set search_path = '' as $$
declare selected_role text;
begin
  select m.role into selected_role from aa_private.members m where m.user_id=auth.uid();
  if selected_role is null then raise exception 'Access denied' using errcode='42501'; end if;
  return selected_role;
end $$;

-- Heartbeat and unread gifts for only this authenticated device. Online means a
-- foreground tab sent a heartbeat within 35 seconds.
create or replace function public.aa_sync(p_device uuid,p_tab uuid,p_visible boolean)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  viewer uuid := auth.uid();
  selected_role text;
  partner_online boolean;
  inbox jsonb;
begin
  select m.role into selected_role from aa_private.members m where m.user_id=viewer;
  if selected_role is null or p_device is null or p_tab is null or p_visible is null then
    raise exception 'Access denied' using errcode='42501';
  end if;
  insert into aa_private.presence(user_id,tab_id,visible,last_seen)
    values(viewer,p_tab,p_visible,now())
    on conflict (user_id,tab_id) do update set visible=excluded.visible,last_seen=excluded.last_seen;
  delete from aa_private.presence where user_id=viewer and last_seen < now()-interval '2 days';
  select exists(select 1 from aa_private.presence p
    join aa_private.members m on m.user_id=p.user_id
    where p.user_id<>viewer and p.visible and p.last_seen>now()-interval '35 seconds') into partner_online;
  -- Every device receives gifts independently. Up to the last 30 days are replayable
  -- on a newly signed-in device; each acknowledged gift is skipped thereafter.
  select coalesce(jsonb_agg(to_jsonb(q) order by q.created_at,q.id),'[]'::jsonb) into inbox
  from (
    select g.id,g.kind,g.created_at,m.role as sender_role
    from aa_private.gifts g join aa_private.members m on m.user_id=g.sender_id
    where g.recipient_id=viewer and g.created_at>now()-interval '30 days'
      and not exists (select 1 from aa_private.receipts r
        where r.user_id=viewer and r.device_id=p_device and r.gift_id=g.id)
    order by g.created_at,g.id limit 20
  ) q;
  return jsonb_build_object('role',selected_role,'online',partner_online,'gifts',inbox);
end $$;

-- Authenticated send, server chooses exactly the other member. Idempotent client
-- request ID and a per-account rate limit, even if multiple devices send at once.
create or replace function public.aa_send(p_kind text,p_id uuid)
returns uuid language plpgsql security definer set search_path = '' as $$
declare sender uuid:=auth.uid(); receiver uuid; selected_role text;
begin
  select m.role into selected_role from aa_private.members m where m.user_id=sender for update;
  if selected_role is null then raise exception 'Access denied' using errcode='42501'; end if;
  if p_kind is null or p_kind not in ('hug','kiss') or p_id is null then
    raise exception 'Invalid gift' using errcode='22023';
  end if;
  if exists(select 1 from aa_private.gifts g where g.id=p_id and g.sender_id=sender and g.kind=p_kind) then return p_id; end if;
  select m.user_id into receiver from aa_private.members m where m.user_id<>sender;
  if receiver is null then raise exception 'Partner not configured'; end if;
  if exists(select 1 from aa_private.gifts g where g.sender_id=sender and g.created_at>now()-interval '1.5 seconds')
    then raise exception 'Please wait a moment' using errcode='P0001'; end if;
  insert into aa_private.gifts(id,sender_id,recipient_id,kind) values(p_id,sender,receiver,p_kind);
  return p_id;
end $$;

create or replace function public.aa_received(p_device uuid,p_id uuid)
returns boolean language plpgsql security definer set search_path = '' as $$
declare viewer uuid:=auth.uid();
begin
  if p_device is null or p_id is null
     or not exists(select 1 from aa_private.members where user_id=viewer)
     or not exists(select 1 from aa_private.gifts where id=p_id and recipient_id=viewer)
  then raise exception 'Access denied' using errcode='42501'; end if;
  insert into aa_private.receipts(user_id,device_id,gift_id)
    values(viewer,p_device,p_id) on conflict do nothing;
  return true;
end $$;

create or replace function public.aa_offline(p_tab uuid)
returns boolean language plpgsql security definer set search_path = '' as $$
declare viewer uuid:=auth.uid();
begin
  if not exists(select 1 from aa_private.members where user_id=viewer)
     then raise exception 'Access denied' using errcode='42501'; end if;
  update aa_private.presence set visible=false,last_seen=now()
    where user_id=viewer and tab_id=p_tab;
  return true;
end $$;

-- No public/anonymous execution, no direct database access by browser clients.
revoke execute on function public.aa_whoami() from public, anon, authenticated;
revoke execute on function public.aa_sync(uuid,uuid,boolean) from public, anon, authenticated;
revoke execute on function public.aa_send(text,uuid) from public, anon, authenticated;
revoke execute on function public.aa_received(uuid,uuid) from public, anon, authenticated;
revoke execute on function public.aa_offline(uuid) from public, anon, authenticated;
grant execute on function public.aa_whoami() to authenticated;
grant execute on function public.aa_sync(uuid,uuid,boolean) to authenticated;
grant execute on function public.aa_send(text,uuid) to authenticated;
grant execute on function public.aa_received(uuid,uuid) to authenticated;
grant execute on function public.aa_offline(uuid) to authenticated;
commit;
