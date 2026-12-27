"""A thin database layer: SQLite for local use, Postgres (e.g. Supabase) in production.

Queries are written once with `?` placeholders. Set DATABASE_URL to a
postgres:// URL to use Postgres; anything else is a SQLite file path.

Postgres connections come from a small pool (CP_DB_POOL, default 7), however
many requests are being served at once: a hosted pooler only allows so many.
A connection the server closed while it sat idle is replaced without the
request noticing.
"""
from __future__ import annotations

import hashlib
import os
import queue
import secrets
import sqlite3
import threading
from pathlib import Path

SCHEMA_DIR = Path(__file__).parent / "schema"


class Row(dict):
    """Rows behave like sqlite3.Row on both backends: r["name"], r.name in templates, r[0]."""

    def __getitem__(self, k):
        if isinstance(k, int):
            return list(self.values())[k]
        return super().__getitem__(k)


class Cursor:
    def __init__(self, rows, rowcount):
        self._rows, self.rowcount = rows, rowcount

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return self._rows

    def __iter__(self):
        return iter(self._rows)


class DB:
    def __init__(self, url: str):
        self.url = url
        self.pg = url.startswith(("postgres://", "postgresql://"))
        self._local = threading.local()  # the connection this thread holds, and how deep it's nested
        self.dropped: tuple = ()
        if self.pg:
            import psycopg  # optional dependency
            self.dropped = (psycopg.OperationalError, psycopg.InterfaceError)
            # 7, because two copies of the site run side by side during a deploy, and Supabase's
            # session pooler takes 15 connections on its smaller databases
            size = max(1, int(os.environ.get("CP_DB_POOL", "7") or 7))
            self._idle: queue.LifoQueue = queue.LifoQueue()
            self._slots = threading.BoundedSemaphore(size)

    def _open(self):
        if self.pg:
            import psycopg
            from psycopg.rows import dict_row
            return psycopg.connect(self.url, row_factory=dict_row, prepare_threshold=None, connect_timeout=15)
        Path(self.url).parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(self.url, check_same_thread=False)
        c.row_factory = lambda cur, row: Row(zip([d[0] for d in cur.description], row))
        c.execute("pragma journal_mode=wal")
        return c

    def _take(self):
        """The connection for this thread's transaction. A `with db()` inside another
        one on the same thread shares it, so a request never holds two."""
        st = self._local
        if getattr(st, "depth", 0):
            st.depth += 1
            return st.conn
        if not self.pg:
            if getattr(st, "conn", None) is None:
                st.conn = self._open()  # SQLite: one per thread, kept
        else:
            if not self._slots.acquire(timeout=30):
                raise RuntimeError("the database is busy; try again in a moment")
            try:
                try:
                    st.conn = self._idle.get_nowait()
                except queue.Empty:
                    st.conn = self._open()
            except BaseException:
                self._slots.release()
                raise
        st.depth, st.fresh = 1, True  # fresh: nothing has run in this transaction yet
        return st.conn

    def _reopen(self):
        """Swap a connection the server dropped for a new one, mid-`with`."""
        st = self._local
        try:
            st.conn.close()
        except Exception:
            pass
        st.conn = self._open()
        return st.conn

    def _give(self, ok: bool):
        st = self._local
        st.depth -= 1
        if st.depth:
            return  # the outer `with` commits
        c = st.conn
        if not self.pg:
            c.commit() if ok else c.rollback()
            return
        st.conn = None
        try:
            c.commit() if ok else c.rollback()
            self._idle.put(c)
        except BaseException:
            try:
                c.close()
            except Exception:
                pass
            if ok:
                raise  # a commit that failed is an error; a rollback on a dead connection isn't
        finally:
            self._slots.release()

    def __call__(self):
        return Tx(self)

    def init(self):
        sql = (SCHEMA_DIR / ("postgres.sql" if self.pg else "sqlite.sql")).read_text()
        with self() as c:
            if self.pg:
                c.raw.execute(sql)
            else:
                c.raw.executescript(sql)
            # Databases made by older versions: add columns that came later.
            for table, col, kind in MIGRATE:
                if self.pg:
                    c.raw.execute(f"alter table {table} add column if not exists {col} {kind}")
                elif col not in {r[1] for r in c.raw.execute(f"pragma table_info({table})")}:
                    c.raw.execute(f"alter table {table} add column {col} {kind}")
            # A trace published anonymously has no account on it, so items.user_id may be
            # empty. Older databases made it required.
            if self.pg:
                c.raw.execute("alter table items alter column user_id drop not null")
            elif any(r[1] == "user_id" and r[3] for r in c.raw.execute("pragma table_info(items)")):
                # SQLite can't change a column, so move the rows into a table made by today's schema.
                old = [r[1] for r in c.raw.execute("pragma table_info(items)")]
                c.raw.execute("alter table items rename to items_old")
                c.raw.executescript(sql)
                cols = ",".join(x for x in old if x in {r[1] for r in c.raw.execute("pragma table_info(items)")})
                c.raw.execute(f"insert into items({cols}) select {cols} from items_old")
                c.raw.execute("drop table items_old")
                c.raw.executescript(sql)  # the indexes went with the old table
            fill_pids(c)
            c.raw.execute("create unique index if not exists items_pid on items(pid)")
            hash_sessions(c)


PID_LETTERS = "abcdefghjkmnpqrstuvwxyz"       # no i, l or o: they read as 1 and 0
PID_CHARS = PID_LETTERS + "23456789"


def new_pid() -> str:
    """A trace's id: ten random characters, about 50 bits. It starts with a letter, so it is
    never all digits and can't be taken for one of the row numbers that links used to carry."""
    return secrets.choice(PID_LETTERS) + "".join(secrets.choice(PID_CHARS) for _ in range(9))


def fill_pids(c) -> int:
    """Give a random id to every trace that has none: the ones from before ids were random."""
    rows = c.execute("select id from items where pid is null").fetchall()
    for r in rows:
        c.execute("update items set pid=? where id=?", (new_pid(), r["id"]))
    return len(rows)


def hash_sessions(c) -> int:
    """Hash the logins saved before the table kept only hashes, where they are: the row
    changes and the cookie doesn't, so those browsers stay logged in. A cookie is 43
    characters and a hash is 64, which is how a row from before is told apart."""
    rows = c.execute("select token from sessions where length(token)<>64").fetchall()
    for r in rows:
        c.execute("update sessions set token=? where token=?", (hashlib.sha256(r["token"].encode()).hexdigest(), r["token"]))
    return len(rows)


MIGRATE = (("items", "pid", "text"),
           ("users", "show_stats", "integer default 0"), ("users", "show_traces", "integer default 0"),
           ("items", "cli_privacy", "text"), ("items", "anonymous", "integer default 0"),
           ("items", "n_images", "integer default 0"), ("items", "prompts", "text"), ("items", "auto", "integer default 0"),
           ("items", "n_turns", "integer"), ("items", "n_tokens", "integer"), ("items", "n_model_turns", "integer"),
           ("users", "auto_from", "double precision"), ("users", "anon_traces", "integer default 0"),
           ("users", "email", "text"), ("users", "email_ok", "integer default 0"), ("users", "email_news", "integer default 0"),
           ("users", "news_at", "double precision"), ("users", "news_n", "integer default 0"),
           ("users", "terms_version", "text"), ("users", "terms_at", "double precision"),
           # Off for everyone. show_stats and show_traces are from a setting that is gone, and what was chosen there doesn't count here.
           ("users", "profile_public", "integer default 0"), ("users", "profile_traces", "integer default 0"))


class Tx:
    """`with db() as c:` gives one transaction; commits on success, rolls back on error."""

    def __init__(self, db: DB):
        self.db = db

    def __enter__(self):
        self.raw = self.db._take()
        return self

    def __exit__(self, et, ev, tb):
        self.db._give(et is None)
        return False

    def execute(self, sql: str, params=()) -> Cursor:
        st = self.db._local
        if self.db.pg:
            sql = sql.replace("?", "%s")
            try:
                cur = self.raw.execute(sql, params)
            except self.db.dropped:
                if not st.fresh:
                    raise
                # The server closed this connection while it was idle. Nothing has run on
                # it in this transaction, so ask again on a new one.
                self.raw = self.db._reopen()
                cur = self.raw.execute(sql, params)
            rows = [Row(r) for r in cur.fetchall()] if cur.description else []
        else:
            cur = self.raw.execute(sql, params)
            rows = cur.fetchall() if cur.description else []
        st.fresh = False
        return Cursor(rows, cur.rowcount)


def from_env(default_path: str) -> DB:
    return DB(os.environ.get("DATABASE_URL") or default_path)
