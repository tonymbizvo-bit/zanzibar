-- Zanzibar trip app: data is locked away from the public API.
-- The app can only reach it through the functions below, and each one checks the couple's secret code.

create extension if not exists pgcrypto with schema extensions;

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create table if not exists private.passcode (
  id int primary key default 1 check (id = 1),
  hash text not null
);

create table if not exists public.deposits (
  id uuid primary key default gen_random_uuid(),
  amount numeric(12,2) not null check (amount > 0 and amount <= 1000000),
  note text check (note is null or char_length(note) <= 80),
  created_at timestamptz not null default now()
);

create table if not exists public.fun (
  id text primary key check (id in ('jetski','jetcar','sunset','photos','drone','snorkel','rock','jozani')),
  booked boolean not null default false,
  updated_at timestamptz not null default now()
);

create table if not exists public.settings (
  id int primary key default 1 check (id = 1),
  goal numeric(12,2) not null default 60000 check (goal >= 1000 and goal <= 10000000)
);
insert into public.settings (id) values (1) on conflict (id) do nothing;

alter table public.deposits enable row level security;
alter table public.fun enable row level security;
alter table public.settings enable row level security;
revoke all on public.deposits, public.fun, public.settings from anon, authenticated;

create or replace function private.check_code(code text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if code is null or not exists (
    select 1 from private.passcode p where p.hash = extensions.crypt(code, p.hash)
  ) then
    raise exception 'wrong_code' using errcode = '28000';
  end if;
end $$;

create or replace function public.trip_state(code text)
returns json language plpgsql security definer set search_path = '' as $$
begin
  perform private.check_code(code);
  return json_build_object(
    'goal', (select s.goal from public.settings s where s.id = 1),
    'deposits', coalesce((select json_agg(json_build_object('id', d.id, 'amount', d.amount, 'note', d.note, 'date', d.created_at) order by d.created_at desc) from public.deposits d), '[]'::json),
    'fun', coalesce((select json_object_agg(f.id, f.booked) from public.fun f), '{}'::json)
  );
end $$;

create or replace function public.trip_add_deposit(code text, p_amount numeric, p_note text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform private.check_code(code);
  insert into public.deposits (amount, note) values (round(p_amount, 2), nullif(left(trim(coalesce(p_note, '')), 80), ''));
end $$;

create or replace function public.trip_delete_deposit(code text, p_id uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform private.check_code(code);
  delete from public.deposits where id = p_id;
end $$;

create or replace function public.trip_set_booked(code text, p_id text, p_booked boolean)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform private.check_code(code);
  insert into public.fun (id, booked, updated_at) values (p_id, p_booked, now())
  on conflict (id) do update set booked = excluded.booked, updated_at = now();
end $$;

create or replace function public.trip_set_goal(code text, p_goal numeric)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform private.check_code(code);
  update public.settings set goal = round(p_goal, 2) where id = 1;
end $$;

revoke all on function private.check_code(text) from public, anon, authenticated;
revoke all on function public.trip_state(text), public.trip_add_deposit(text, numeric, text), public.trip_delete_deposit(text, uuid), public.trip_set_booked(text, text, boolean), public.trip_set_goal(text, numeric) from public;
grant execute on function public.trip_state(text), public.trip_add_deposit(text, numeric, text), public.trip_delete_deposit(text, uuid), public.trip_set_booked(text, text, boolean), public.trip_set_goal(text, numeric) to anon, authenticated;
