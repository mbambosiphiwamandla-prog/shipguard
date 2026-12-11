create table public.notes (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  body text not null
);

alter table public.notes enable row level security;
