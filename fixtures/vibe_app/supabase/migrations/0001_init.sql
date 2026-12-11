create table public.posts (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  body text
);

create table public.comments (
  id bigint generated always as identity primary key,
  post_id bigint references public.posts (id) on delete cascade,
  body text
);

create table public.products (
  id bigint generated always as identity primary key,
  name text not null
);

alter table public.products enable row level security;

create policy "anyone can do anything with products"
  on public.products for all
  using (true)
  with check (true);

insert into storage.buckets (id, name, public)
values ('avatars', 'avatars', true);
