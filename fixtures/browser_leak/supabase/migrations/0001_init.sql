create table public.orders (
  id bigint generated always as identity primary key,
  user_id uuid not null
);

alter table public.orders enable row level security;

create policy "own orders" on public.orders for select using (auth.uid() = user_id);
