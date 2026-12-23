-- Local development schema. Production uses postgres.sql.
create table if not exists users(
  id integer primary key, name text unique not null, pw text not null, created real not null,
  about text default '', is_admin integer default 0, api_token text unique,
  show_stats integer default 0, show_traces integer default 0);
-- sessions.token is the sha256 of the cookie a browser holds, never the cookie.
create table if not exists sessions(token text primary key, user_id integer not null, created real not null);
create table if not exists items(
  id integer primary key, user_id integer, kind text not null, title text not null,
  notes text default '', outcome text default 'unsure', harness text, model text,
  blob_key text not null, bytes integer default 0, search_text text default '',
  n_msgs integer default 0, n_tools integer default 0, sha text unique, created real not null,
  published real, flags integer default 0, dead integer default 0, cli_privacy text,
  anonymous integer default 0,
  held text,  -- user_id is empty once a trace is published anonymously
  pid text);  -- the trace's id in links and downloads: random, so it says nothing about how many there are
create table if not exists comments(
  id integer primary key, item_id integer not null, user_id integer not null, step integer, verdict text,
  text text not null, created real not null, dead integer default 0);
create table if not exists flags(user_id integer, item_id integer, primary key(user_id, item_id));
create index if not exists items_pub on items(published);
create index if not exists items_user on items(user_id);
create index if not exists comments_item on comments(item_id);
-- API tokens, one per device. Only a hash is stored.
create table if not exists tokens(
  id integer primary key, user_id integer not null, hash text unique not null, label text default '',
  created real not null, last_used real);
-- Pending `commontraces login` requests (device flow), kept for 15 minutes.
create table if not exists devices(
  code_hash text primary key, user_code text unique not null, label text default '', created real not null,
  user_id integer, denied integer default 0);
create index if not exists tokens_user on tokens(user_id);
