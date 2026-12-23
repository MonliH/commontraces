-- Postgres schema (works on Supabase). Run once; the app also runs it on start.
-- The app connects directly with DATABASE_URL, so row level security is on and
-- no policies are granted: Supabase's public API keys can read nothing.
create table if not exists users(
  id bigint generated always as identity primary key, name text unique not null, pw text not null,
  created double precision not null, about text default '', is_admin integer default 0, api_token text unique,
  show_stats integer default 0, show_traces integer default 0);
-- sessions.token is the sha256 of the cookie a browser holds, never the cookie.
create table if not exists sessions(token text primary key, user_id bigint not null references users(id) on delete cascade,
  created double precision not null);
create table if not exists items(
  id bigint generated always as identity primary key, user_id bigint references users(id),
  kind text not null, title text not null, notes text default '', outcome text default 'unsure',
  harness text, model text, blob_key text not null, bytes integer default 0, search_text text default '',
  n_msgs integer default 0, n_tools integer default 0, sha text unique, created double precision not null,
  published double precision, flags integer default 0, dead integer default 0, cli_privacy text,
  anonymous integer default 0,
  held text,  -- user_id is empty once a trace is published anonymously
  pid text,   -- the trace's id in links and downloads: random, so it says nothing about how many there are
  tsv tsvector generated always as (
    setweight(to_tsvector('english', coalesce(title, '')), 'A') ||
    setweight(to_tsvector('english', coalesce(notes, '') || ' ' || coalesce(harness, '') || ' ' || coalesce(model, '')), 'B') ||
    setweight(to_tsvector('english', coalesce(search_text, '')), 'C')) stored);
create table if not exists comments(
  id bigint generated always as identity primary key, item_id bigint not null references items(id) on delete cascade,
  user_id bigint not null references users(id), step integer, verdict text, text text not null,
  created double precision not null, dead integer default 0);
create table if not exists flags(user_id bigint, item_id bigint, primary key(user_id, item_id));
create index if not exists items_pub on items(published);
create index if not exists items_user on items(user_id);
create index if not exists items_model on items(harness, model);
create index if not exists items_tsv on items using gin(tsv);
create index if not exists comments_item on comments(item_id);
-- API tokens, one per device. Only a hash is stored.
create table if not exists tokens(
  id bigint generated always as identity primary key, user_id bigint not null references users(id) on delete cascade,
  hash text unique not null, label text default '', created double precision not null, last_used double precision);
-- Pending `commontraces login` requests (device flow), kept for 15 minutes.
create table if not exists devices(
  code_hash text primary key, user_code text unique not null, label text default '', created double precision not null,
  user_id bigint references users(id) on delete cascade, denied integer default 0);
create index if not exists tokens_user on tokens(user_id);
alter table users enable row level security;
alter table sessions enable row level security;
alter table items enable row level security;
alter table comments enable row level security;
alter table flags enable row level security;
alter table tokens enable row level security;
alter table devices enable row level security;
