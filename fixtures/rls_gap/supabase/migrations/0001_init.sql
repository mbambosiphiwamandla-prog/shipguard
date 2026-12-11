create table public.notes (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  body text not null,
  created_at timestamptz not null default now()
);
