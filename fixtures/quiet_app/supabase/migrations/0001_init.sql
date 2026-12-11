-- Initial schema for quiet-app.
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  email text not null,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

create policy "profiles are readable by their owner"
  on public.profiles for select
  using (auth.uid() = id);

create policy "profiles are writable by their owner"
  on public.profiles for update
  using (auth.uid() = id)
  with check (auth.uid() = id);

create table public.products (
  id bigint generated always as identity primary key,
  name text not null,
  published boolean not null default false
);

alter table public.products enable row level security;

create policy "published products are readable"
  on public.products for select
  using (published = true);
