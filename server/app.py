"""commontraces: a public commons for agent traces.

One process, server-rendered pages. Metadata and the search index live in
Postgres (or SQLite locally); trace files live in a bucket (or a local folder).
Run: uvicorn app:app --port 8000
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from collections import defaultdict
from pathlib import Path

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT.parent / "cli"))
import commontraces as ct  # noqa: E402  (the cli's redaction rules and importers)
import db as dblib  # noqa: E402
import mail  # noqa: E402
import storage  # noqa: E402
import telemetry  # noqa: E402

DATA = Path(os.environ.get("CP_DATA_DIR", ROOT / "data"))
SECRET = os.environ.get("CP_SECRET") or secrets.token_hex(32)
SITE_NAME = os.environ.get("CP_NAME", "commontraces")
SOURCE_URL = os.environ.get("CP_SOURCE_URL", "https://github.com/")
CONTACT = os.environ.get("CP_CONTACT", "").strip()  # an email address for the footer; none shown when unset
# Public address of the bucket (e.g. an R2 custom domain). When set, trace pages,
# downloads and the index of everything are read straight from the bucket, not the server.
PUBLIC_URL = os.environ.get("CP_PUBLIC_URL", "").rstrip("/")
# One line for each published trace, with the address of its file. People who want
# everything read this and then fetch the files, so there is no one huge download.
INDEX_KEY = "exports/index.jsonl.gz"
# How often this process rewrites that file when CP_PUBLIC_URL is set. 0 turns it off
# (run export.py from cron yourself).
EXPORT_HOURS = float(os.environ.get("CP_EXPORT_HOURS", "24") or 0)
# Optional Cloudflare Turnstile bot check on sign-up. Both empty means off.
TURNSTILE_SITEKEY = os.environ.get("CP_TURNSTILE_SITEKEY", "")
TURNSTILE_SECRET = os.environ.get("CP_TURNSTILE_SECRET", "")
# gitleaks reads every upload after the cli's own rules (see the cli). The image installs
# the release the cli names; where it's missing, only the rules check an upload.
print("gitleaks:", ct.gitleaks_bin() or "not installed, so uploads are checked with the rules only", flush=True)
# Behind a proxy, the header that holds the visitor's address (e.g. CF-Connecting-IP).
# Only trust it if every request comes through that proxy: see CP_ORIGIN_SECRET.
CLIENT_IP_HEADER = os.environ.get("CP_CLIENT_IP_HEADER", "")
# If set, requests must carry X-Origin-Auth with this value. Have the proxy add it
# (a Cloudflare request header rule), so nobody can reach the app around the proxy.
ORIGIN_SECRET = os.environ.get("CP_ORIGIN_SECRET", "")
MAX_BYTES = ct.MAX_UPLOAD  # a whole trace, pictures included: the same number the cli checks before it uploads
TOO_BIG = "a trace is capped at 25 MB with its pictures, and 10 MB without them"
ARTIFACT_BYTES = 2 ** 20  # a diff or some notes; nothing that isn't a session needs more
DAILY_BYTES = 200 * 2 ** 20  # what one account may upload in a day, drafts included
DRAFT_TTL = ct.DRAFT_DAYS * 86400  # a draft nobody publishes is deleted after this
AUTO_WAITING = 20  # drafts waiting for their owner: at this many, a machine that uploads by itself is told to stop
AUTO_IDLE = 14 * 86400  # and it's told to stop when its drafts have gone this long without their owner opening one
FLAGS_TO_HIDE = 3

@contextlib.asynccontextmanager
async def lifespan(_app):
    # Only a running server keeps house; tests and export.py import this file without it.
    threading.Thread(target=_housekeeping, daemon=True, name="housekeeping").start()
    yield
    telemetry.flush()  # the last few seconds of counts, before the process goes


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def only_through_proxy(request: Request, call_next):
    sent = request.headers.get("x-origin-auth", "").encode("latin-1", "replace")
    if ORIGIN_SECRET and not hmac.compare_digest(sent, ORIGIN_SECRET.encode()):
        return PlainTextResponse("not found", status_code=404)
    if not same_site_form(request):
        return PlainTextResponse("that form was sent from another site", status_code=403)
    head = request.method == "HEAD"  # `curl -I` and uptime checks: answer as for GET, without the body
    if head:
        request.scope["method"] = "GET"
    resp = await call_next(request)
    if telemetry.on() and not head:
        try:
            count(request, resp)
        except Exception as e:  # counting never gets in the way of an answer
            print(f"telemetry: {type(e).__name__}", file=sys.stderr, flush=True)
    if head:
        request.scope["method"] = "HEAD"
        async for _ in resp.body_iterator:
            pass
        resp = Response(status_code=resp.status_code, headers=dict(resp.headers))
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")  # nobody frames the page that approves a login
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if request.url.path.startswith("/api/"):
        # An answer can hold a draft's title or a link made only for the account that asked.
        # Nothing along the way keeps a copy.
        resp.headers.setdefault("Cache-Control", "private, no-store")
    return resp


def same_site_form(request: Request) -> bool:
    """Whether a form a browser sent came from this site. A page elsewhere that posts one
    names itself in Origin (or Referer). Without this check another site could post the
    login form with its own account: the visitor would be signed in as them, and whatever
    the visitor uploaded next would land in that account. Requests with neither header
    (the cli's API, curl, a mail program's unsubscribe) are left alone."""
    if request.url.path.startswith("/api/") or request.method in ("GET", "HEAD", "OPTIONS"):
        return True
    source = request.headers.get("origin") or request.headers.get("referer") or ""
    return not source or urllib.parse.urlsplit(source).netloc == request.headers.get("host", "")
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
tpl = Jinja2Templates(directory=ROOT / "templates")


def size_words(n: int) -> str:
    """A number of bytes the way a person says it: 512 bytes, 3.4 KB, 1.2 MB, 5.1 GB, 2.0 TB."""
    n = max(0, int(n or 0))
    if n < 1000:
        return f"{n} byte{'' if n == 1 else 's'}"
    for unit in ("KB", "MB", "GB"):
        n /= 1000
        if n < 999.95:  # 999.96 KB would print as 1000.0 KB
            return f"{n:.1f} {unit}"
    return f"{n / 1000:,.1f} TB"


tpl.env.filters["size"] = size_words

db = dblib.from_env(str(DATA / "commontraces.db"))
db.init()
store = storage.from_env(str(DATA / "blobs"))

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
_hits: dict[str, list[float]] = defaultdict(list)
_hits_lock = threading.Lock()


def client_ip(request: Request) -> str:
    """The visitor's address, for rate limits. Never taken from X-Forwarded-For, which clients can fake."""
    if CLIENT_IP_HEADER:
        v = request.headers.get(CLIENT_IP_HEADER, "").strip()
        if v:
            return v
    return request.client.host if request.client else "?"


def limited(key: str, n: int, window: float) -> bool:
    """In-memory rate limit. True means over the limit."""
    now = time.time()
    with _hits_lock:  # requests run in threads, and two at once would each count only their own
        q = [t for t in _hits[key] if now - t < window]
        _hits[key] = q
        if len(q) >= n:
            return True
        q.append(now)
        return False


# ---------------------------------------------------------------------------
# counting (see telemetry.py: off unless CP_POSTHOG_KEY is set)
# ---------------------------------------------------------------------------
# Files whose fetch is a step on the way from the home page to a published trace.
FETCHES = {
    "/install.sh": ("installer_fetched", {"script": "sh"}),
    "/install.ps1": ("installer_fetched", {"script": "ps1"}),
    "/dl/{name}": ("cli_downloaded", {"how": "install"}),
    "/commontraces.py": ("cli_downloaded", {"how": "update"}),
    "/api/cli": ("cli_update_check", {}),  # an installed cli asks once a day
    "/skill.md": ("skill_read", {}),
    "/prompt.txt": ("prompt_fetched", {}),
    "/data/index.jsonl": ("index_downloaded", {}),
    "/item/{iid}.jsonl": ("trace_downloaded", {}),
}
UTM = ("utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term", "ref")


def note(request: Request, event: str, **props) -> None:
    """Something worth counting happened in this request. It's sent after the answer, with
    the same few facts as every other event and nothing that says whose request it was."""
    request.scope.setdefault("tel", []).append((event, props))


def count(request: Request, resp) -> None:
    """Queue this request's events: a page view when a browser was given a page, a fetch
    from the table above, whatever the endpoint noted, and a refusal by the API."""
    route = getattr(request.scope.get("route"), "path", "")
    if not route or route.startswith("/static"):
        return
    ua = request.headers.get("user-agent", "")[:300]
    events = list(request.scope.get("tel") or [])
    if request.method == "GET" and resp.status_code == 200:
        prefetch = "prefetch" in (request.headers.get("sec-purpose") or request.headers.get("purpose") or "")
        if route in FETCHES:
            if not telemetry.crawler(ua):  # a search engine that reads the install script isn't installing
                events.append(FETCHES[route])
        elif resp.headers.get("content-type", "").startswith("text/html") and telemetry.browser(ua) and not prefetch:
            events.append(("$pageview", {}))
    elif request.method == "POST" and route.startswith("/api/") and resp.status_code >= 400 and resp.status_code != 428:
        # 428 is the cli asking whether its login was approved yet, every two seconds
        events.append(("api_refused", {"status": resp.status_code, "why": request.scope.get("tel_why")}))
    if not events:
        return
    # The page is its route, so no username, trace id or token in an address is sent, and
    # of the query string only the tags that say where a visitor came from.
    q = urllib.parse.parse_qs(request.url.query)
    tags = {k: q[k][0][:100] for k in UTM if q.get(k)}
    site = site_url(request)
    cli = re.match(r"commontraces/(\d+\.\d+\.\d+)", ua)
    base = {"$current_url": site + route + ("?" + urllib.parse.urlencode(tags) if tags else ""), "$pathname": route,
            "$host": urllib.parse.urlsplit(site).netloc, "$raw_user_agent": ua, **tags,
            "client": "cli" if cli else "browser" if telemetry.browser(ua) else "other", "cli_version": cli.group(1) if cli else None,
            "signed_in": bool(request.cookies.get("s") or request.headers.get("authorization"))}
    country = request.headers.get("cf-ipcountry", "").upper()
    if re.fullmatch(r"[A-Z]{2}", country) and country not in ("XX", "T1"):
        base["$geoip_country_code"] = country
    came = urllib.parse.urlsplit(request.headers.get("referer", ""))
    if not came.netloc:
        base["$referrer"] = base["$referring_domain"] = "$direct"
    elif came.netloc != base["$host"]:  # which page on another site, without its query string
        base["$referrer"], base["$referring_domain"] = f"{came.scheme}://{came.netloc}{came.path}"[:300], came.netloc[:100]
    who = telemetry.visitor(SECRET, client_ip(request))
    if limited("count:" + who, 600, 3600):  # one address in a loop can't run up the bill for events
        return
    for event, props in events:
        if props.get("anonymous"):
            # The site keeps no record of who published a trace anonymously, so its count is
            # tied to no visitor either, and carries the hour, as the trace's own page does.
            telemetry.capture(event, "anonymous", props, now=time.time() // 3600 * 3600)
        else:
            telemetry.capture(event, who, {**base, **props})


def hash_pw(pw: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1)
    return salt.hex() + ":" + h.hex()


def check_pw(pw: str, stored: str) -> bool:
    salt, _ = stored.split(":")
    return hmac.compare_digest(hash_pw(pw, bytes.fromhex(salt)), stored)


def csrf_for(token: str) -> str:
    return hmac.new(SECRET.encode(), token.encode(), "sha256").hexdigest()[:32]


def token_hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


def session_keys(cookie: str) -> tuple[str, str]:
    """What a browser's cookie can stand as in sessions.token: its hash, which is all we keep,
    or the cookie itself in a row from before sessions were hashed. A cookie shaped like a
    hash is only ever looked up by its own hash, so a hash read out of the database logs
    nobody in."""
    h = token_hash(cookie)
    return (h, h if re.fullmatch(r"[0-9a-f]{64}", cookie) else cookie)


def new_token(c, uid: int, label: str) -> str:
    """A token for the cli or an agent. We keep only its hash, so it's shown once."""
    tok = "ct_" + secrets.token_urlsafe(32)
    c.execute("insert into tokens(user_id, hash, label, created) values(?,?,?,?)",
              (uid, token_hash(tok), label[:80], time.time()))
    return tok


def current_user(request: Request, c):
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        tok = auth[7:].strip()
        # A token can upload drafts and publish them. The rest of the account (deleting,
        # feedback, the profile, logging in other machines) takes a browser login.
        if not tok or not request.url.path.startswith("/api/"):
            return None
        h = token_hash(tok)
        u = c.execute("select u.* from users u join tokens t on t.user_id=u.id where t.hash=?", (h,)).fetchone()
        if u:
            c.execute("update tokens set last_used=? where hash=?", (time.time(), h))
            return u
        return c.execute("select * from users where api_token=?", (tok,)).fetchone()  # tokens made before 0.2
    tok = request.cookies.get("s")
    if not tok:
        return None
    return c.execute("select u.* from users u join sessions s on s.user_id=u.id where s.token in (?,?)", session_keys(tok)).fetchone()


def require_user(request: Request, c, csrf: str | None = None, check_csrf=True):
    u = current_user(request, c)
    if not u and request.headers.get("authorization"):
        if not request.url.path.startswith("/api/"):
            raise HTTPException(403, "a token only works for uploading and publishing; use the site for this")
        raise HTTPException(401, "this machine's login isn't valid any more; run `commontraces login`")
    if not u and request.url.path.startswith("/api/"):
        raise HTTPException(401, "log in first")
    if not u:
        raise HTTPException(303, headers={"Location": "/login"})
    if check_csrf and not request.headers.get("authorization"):
        tok = request.cookies.get("s", "")
        sent = csrf or request.headers.get("x-csrf", "")
        if not hmac.compare_digest(sent, csrf_for(tok)):
            raise HTTPException(403, "bad form token, reload the page")
    return u


def ago(t: float) -> str:
    s = int(time.time() - t)
    for n, u in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if s >= n:
            k = s // n
            return f"{k} {u}{'s' if k > 1 else ''} ago"
    return "just now"


def until(t: float) -> str:
    """How long until time t, in the largest unit that fits: "6 days", "3 hours"."""
    s = int(t - time.time())
    for n, u in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if s >= n:
            k = s // n
            return f"{k} {u}{'s' if k > 1 else ''}"
    return "a minute"


def _static_version() -> str:
    h = hashlib.sha256()
    for p in sorted((ROOT / "static").iterdir()):
        if p.is_file():
            h.update(p.read_bytes())
    return h.hexdigest()[:10]


# Pages link to /static/x?v=<this>. Browsers and the CDN keep static files for hours,
# so without it a fix to the scripts wouldn't reach people who had the old copy.
STATIC_V = _static_version()


def render(request: Request, name: str, c, **ctx):
    u = current_user(request, c)
    ctx.setdefault("steps", None)
    ctx.update(request=request, me=u, site=SITE_NAME, ref=ref, ago=ago, until=until, draft_ttl=DRAFT_TTL, source_url=SOURCE_URL if SOURCE_OK else "", contact=CONTACT,
               site_url=site_url(request), v=STATIC_V, csrf=csrf_for(request.cookies.get("s", "")) if u else "",
               turnstile=TURNSTILE_SITEKEY, agent_prompt=agent_prompt(request),
               uv_install=uv_install(request),
               mail_on=mail.on(), counting=telemetry.on(),
               path=request.url.path)
    r = tpl.TemplateResponse(request, name, ctx)
    if u:  # it may show drafts, an email or a csrf token: no copy of it is kept
        r.headers["Cache-Control"] = "private, no-store"
    return r


def uv_install(request: Request) -> str:
    """The uv way to do what the installer does: install the cli, then log in."""
    site = site_url(request)
    login = "commontraces login" if site == "https://commontraces.org" else f"commontraces --site {site} login"
    return "uv tool install " + ("commontraces" if PYPI_OK else f"{site}/dl/{WHEEL_NAME}") + " && " + login


def agent_prompt(request: Request) -> str:
    """The prompt people paste into their agent, shown with the steps and served at /prompt.txt.
    It names the site the short way, commontraces.org. A site without https keeps its scheme,
    since an agent would otherwise try https and find nothing."""
    site = site_url(request)
    host = site[len("https://"):] if site.startswith("https://") else site
    return (ROOT / "install" / "prompt.txt").read_text().replace("__HOST__", host).replace("__SITE__", site).strip()


# Whether the source link leads anywhere. The page only says the code is open while
# the repository is public; housekeeping looks once an hour.
SOURCE_OK = os.environ.get("CP_SOURCE_PUBLIC") == "1"


def source_is_public() -> bool:
    import urllib.request
    if not SOURCE_URL.startswith("https://") or SOURCE_URL.rstrip("/") == "https://github.com":
        return False
    try:
        req = urllib.request.Request(SOURCE_URL, method="HEAD", headers={"User-Agent": "commontraces"})
        with urllib.request.urlopen(req, timeout=6) as r:
            return r.status == 200
    except Exception:
        return False


# Whether the cli is on PyPI. The steps only say `uv tool install commontraces` once
# that works; until then they give the wheel this site serves. Housekeeping looks once an hour.
PYPI_OK = os.environ.get("CP_PYPI") == "1"


def on_pypi() -> bool:
    import urllib.request
    try:
        req = urllib.request.Request("https://pypi.org/pypi/commontraces/json", headers={"User-Agent": "commontraces"})
        with urllib.request.urlopen(req, timeout=6) as r:
            return r.status == 200
    except Exception:
        return False


def contributions(c, uid: int) -> dict:
    """What an account has shared, for its owner's eyes. A trace published anonymously
    has no account on it, so all the account keeps is how many there were (anonymous).
    Turns and tokens count only the traces still under the account: sums that took in the
    anonymous ones could be matched against the public traces to tell which they were."""
    # each column is named: Postgres calls every coalesce() "coalesce", and a row is kept by name
    t = c.execute("""select count(*) as n, coalesce(sum(n_msgs),0) as steps, coalesce(sum(n_turns),0) as turns,
        coalesce(sum(n_tokens),0) as tokens from items where user_id=? and published is not null and dead=0""", (uid,)).fetchone()
    anon = c.execute("select anon_traces from users where id=?", (uid,)).fetchone()
    anon = int(anon[0] or 0) if anon else 0
    fb = c.execute("""select count(*) from comments c join items i on i.id=c.item_id
        where c.user_id=? and (i.user_id is null or i.user_id!=?) and c.dead=0""", (uid, uid)).fetchone()[0]
    return {"traces": t["n"] + anon, "anonymous": anon, "steps": int(t["steps"]), "turns": int(t["turns"]),
            "tokens": int(t["tokens"]), "feedback": fb}


def measure(content: str, msgs: list) -> tuple[int, int]:
    """(turns, tokens) of a trace, counted the way the cli's thank-you line counts them: a
    turn is one thing the person asked, and tokens are a quarter of the bytes that aren't pictures."""
    words = len(content.encode()) - sum(len(a.get("data") or "") for a in ct.attachments(msgs))
    return sum(1 for m in msgs if m.get("role") == "user"), max(words, 0) // 4


def model_turns(msgs: list) -> int:
    """How many times the model answered in a trace: its messages, whether they say something or call a tool."""
    return sum(1 for m in msgs if m.get("role") == "assistant")


def backfill(c, limit: int = 200) -> int:
    """Traces saved before turns, tokens, prompts and the model's turns were kept get them now,
    a batch at a time when the site starts. Says how many it filled in."""
    rows = c.execute("""select id, blob_key, published, n_turns from items
        where kind='trace' and (n_turns is null or n_model_turns is null) order by id desc limit ?""", (limit,)).fetchall()
    filled = 0
    for r in rows:
        turns, tokens, asked, model = 0, 0, None, 0
        try:
            content = storage.get_text(store, r["blob_key"])
            msgs = ct.detect_and_convert(content)[2]
            turns, tokens = measure(content, msgs)
            model = model_turns(msgs)
            if r["published"] is None:  # prompts are kept with a draft, for its owner
                asked = json.dumps(ct.asked(msgs), ensure_ascii=False).replace("\x00", "")
        except Exception:  # a file that's gone or unreadable: counted as nothing, and not tried again
            pass
        # Only while its file is the one that was read: publishing a draft moves the file, and a
        # draft published in that moment waits for the next round instead of being counted as nothing.
        if r["n_turns"] is None:
            filled += c.execute("""update items set n_turns=?, n_tokens=?, n_model_turns=?, prompts=coalesce(prompts, ?)
                where id=? and blob_key=?""", (turns, tokens, model, asked, r["id"], r["blob_key"])).rowcount
        else:  # it has the rest already
            filled += c.execute("update items set n_model_turns=? where id=? and blob_key=?", (model, r["id"], r["blob_key"])).rowcount
    return filled


def ref(it) -> str:
    """A trace's id as links, downloads and the API give it: random, so it doesn't say how
    many traces there are. `id` stays the row's number, which only the database uses."""
    return it["pid"] or str(it["id"])


def item_ref(iid: str) -> int:
    """The row number for the id in a link. Links made before ids were random carry the
    row number itself, and those still work."""
    with db() as c:
        if iid.isdigit():
            r = c.execute("select id from items where id=?", (int(iid),)).fetchone() if len(iid) < 18 else None
        else:
            r = c.execute("select id from items where pid=?", (iid,)).fetchone()
    if not r:
        raise HTTPException(404)
    return r["id"]


def path_of(c, iid: int) -> str:
    return "/item/" + ref(c.execute("select id, pid from items where id=?", (iid,)).fetchone())


def api_id(request: Request, it):
    """The id an API answer gives. A cli older than 0.4.4 only takes a number back when you
    publish or delete, so it still gets the row's number."""
    m = re.match(r"commontraces/(\d+)\.(\d+)\.(\d+)", request.headers.get("user-agent", ""))
    return it["id"] if m and tuple(int(x) for x in m.groups()) < (0, 4, 4) else ref(it)


def item_row_sql(where: str) -> str:
    # No author here: a trace is never shown with a name. Its owner sees "yours".
    return f"""select i.id, i.pid, i.title, i.kind, i.harness, i.model, i.outcome, i.n_msgs, i.published, i.created,
      i.dead, i.user_id, i.flags, (select count(*) from comments c where c.item_id=i.id and c.dead=0) as n_comments
      from items i where {where}"""


def cleanup(c):
    dblib.fill_pids(c)  # a draft saved by the version before this one, while both were running
    for r in c.execute("select id, blob_key from items where published is null and created < ?", (time.time() - DRAFT_TTL,)):
        store.delete(r["blob_key"])
        c.execute("delete from items where id=?", (r["id"],))


def content_of(it) -> str:
    return storage.get_text(store, it["blob_key"])


def public_url(key: str) -> str:
    pre = getattr(store, "prefix", "")
    return f"{PUBLIC_URL}/{pre + '/' if pre else ''}{key}"


def trace_src(it, filename: str | None = None) -> str:
    """Where the browser reads a trace from. A published trace has a public address in
    the bucket. A draft or a hidden trace gets a signed link that works for ten minutes,
    made only for someone allowed to see it. Either way the file doesn't pass through
    this server. Without a bucket, this server sends it."""
    if PUBLIC_URL and it["published"] is not None and not it["dead"]:
        return public_url(it["blob_key"])
    if hasattr(store, "presign_get"):
        return store.presign_get(it["blob_key"], filename)
    return f"/item/{ref(it)}.jsonl"


# ---------------------------------------------------------------------------
# pages
# ---------------------------------------------------------------------------
HOME_LATEST = 5     # traces under "Latest contributions" on the home page
BROWSE_LATEST = 10  # and at /browse: a longer look at the latest ones, not a list of everything, which is the download


@app.get("/", response_class=HTMLResponse)
def front(request: Request, p: int = 1):
    if p > 1:
        return RedirectResponse("/browse", 302)  # the home page had pages of its own once
    with db() as c:
        # The home page is the same for everyone, logged in or not: what this is and how to
        # contribute, then the latest few traces.
        rows = c.execute(item_row_sql("i.published is not null and i.dead=0") + f" order by i.published desc limit {HOME_LATEST + 1}").fetchall()
        return render(request, "list.html", c, items=rows[:HOME_LATEST], page=1, more=len(rows) > HOME_LATEST, start=0,
                      contribute=True)


@app.get("/new")
def old_newest():
    return RedirectResponse("/browse", 301)  # what this page was called before


@app.get("/download")
@app.get("/data")
def download_page():
    return RedirectResponse("/download-data", 301)  # what the page has been called before


@app.get("/browse", response_class=HTMLResponse)
def newest(request: Request):
    with db() as c:
        rows = c.execute(item_row_sql("i.published is not null and i.dead=0") + f" order by i.published desc limit {BROWSE_LATEST}").fetchall()
        return render(request, "list.html", c, items=rows, page=1, more=False, start=0, newest=True)


@app.get("/search", response_class=HTMLResponse)
def search(request: Request, q: str = "", p: int = 1):
    q = q.strip()[:200]
    rows = []
    with db() as c:
        if q:
            live = "i.published is not null and i.dead=0"
            if db.pg:
                rows = c.execute(item_row_sql(f"{live} and i.tsv @@ websearch_to_tsquery('english', ?)") +
                                 " order by ts_rank(i.tsv, websearch_to_tsquery('english', ?)) desc limit 31 offset ?",
                                 (q, q, (p - 1) * 30)).fetchall()
            else:
                like = f"%{q}%"
                rows = c.execute(item_row_sql(f"{live} and (i.title like ? or i.notes like ? or i.model like ? or i.search_text like ?)") +
                                 " order by i.published desc limit 31 offset ?", (like, like, like, like, (p - 1) * 30)).fetchall()
        return render(request, "list.html", c, items=rows[:30], page=p, more=len(rows) > 30, start=(p - 1) * 30, q=q, searched=True)


def load_item(c, iid: int, request: Request):
    it = c.execute(item_row_sql("i.id=?").replace(
        "i.dead, i.user_id", "i.dead, i.user_id, i.notes, i.blob_key, i.anonymous, i.n_images, i.prompts, i.auto, "
        "substr(i.search_text, 1, 300) as excerpt"), (iid,)).fetchone()
    if not it:
        raise HTTPException(404)
    me = current_user(request, c)
    owner = me and me["id"] == it["user_id"]
    if it["published"] is None and not owner:
        raise HTTPException(404)
    if it["dead"] and not (owner or (me and me["is_admin"])):
        raise HTTPException(404)
    return it, me, owner


@app.get("/item/{iid}.jsonl")
def raw(request: Request, iid: int = Depends(item_ref)):
    """The trace as a file, named after its id."""
    with db() as c:
        it, _, _ = load_item(c, iid, request)
        name = f"{ref(it)}.jsonl"
        if hasattr(store, "presign_get"):  # straight from the bucket, which is told what to call the file
            r = RedirectResponse(store.presign_get(it["blob_key"], name), 302)
            # A draft's link works for ten minutes without a login, so no cache keeps it;
            # a published trace's is the same public file as everywhere else.
            r.headers["Cache-Control"] = storage.cache_control(it["blob_key"])
            return r
        src = trace_src(it)
        if not src.startswith("/"):
            return RedirectResponse(src, 302)
        return PlainTextResponse(content_of(it), media_type="application/x-ndjson",
                                 headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": storage.cache_control(it["blob_key"])})


@app.get("/item/{iid}", response_class=HTMLResponse)
def item(request: Request, iid: int = Depends(item_ref)):
    with db() as c:
        it, me, owner = load_item(c, iid, request)
        if request.path_params["iid"] != ref(it):  # a link from before ids were random
            return RedirectResponse(f"/item/{ref(it)}", 301)
        # The trace itself is loaded by the browser (static/trace.js), so pages stay small.
        comments = c.execute("""select c.*, u.name as by from comments c join users u on u.id=c.user_id
            where c.item_id=? and c.dead=0 order by c.created""", (iid,)).fetchall()
        draft = it["published"] is None
        if draft and owner:
            looked(c, me)
        return render(request, "item.html", c, it=it, src=trace_src(it), comments=comments, owner=owner,
                      draft=draft, asked=asked_of(it) if draft and owner else [])


def index_lines(base: str = ""):
    """One JSON line for each published trace: what it is, the feedback on it, and where
    its file is. Read from the database alone, a thousand traces at a time, so writing
    it costs the same however big the traces are."""
    last = 0
    while True:
        with db() as c:
            items = c.execute("""select id, pid, kind, title, notes, outcome, harness, model, n_msgs, n_images, bytes, blob_key, published
                from items where published is not null and dead=0 and id > ? order by id limit 1000""", (last,)).fetchall()
            if not items:
                return
            last = items[-1]["id"]
            fb = defaultdict(list)
            for r in c.execute("""select item_id, step, verdict, text from comments
                    where dead=0 and item_id between ? and ? order by id""", (items[0]["id"], last)):
                fb[r["item_id"]].append({"step": r["step"], "verdict": r["verdict"], "text": r["text"]})
        for it in items:
            d = {"id": ref(it), **{k: it[k] for k in ("kind", "title", "notes", "outcome", "harness", "model")}}
            d.update(steps=it["n_msgs"], pictures=it["n_images"] or 0, bytes=it["bytes"], published=int(it["published"]), license="CC0-1.0",
                     url=f"{base}/item/{ref(it)}",
                     file=public_url(it["blob_key"]) if PUBLIC_URL else f"{base}/item/{ref(it)}.jsonl",
                     feedback=fb.get(it["id"], []))
            yield json.dumps(d, ensure_ascii=False) + "\n"


def index_url() -> str:
    return public_url(INDEX_KEY) if PUBLIC_URL else "/data/index.jsonl"


@app.get("/download-data", response_class=HTMLResponse)
def data_page(request: Request):
    with db() as c:
        n = c.execute("select count(*), coalesce(sum(bytes),0) from items where published is not null and dead=0").fetchone()
        return render(request, "data.html", c, index_url=index_url(), gz=bool(PUBLIC_URL), n=n[0], size=n[1],
                      files_url=PUBLIC_URL)


@app.get("/data/index.jsonl")
def data_index(request: Request):
    if PUBLIC_URL:  # the copy in the bucket, gzipped
        return RedirectResponse(public_url(INDEX_KEY), 302)
    return StreamingResponse(index_lines(site_url(request)), media_type="application/x-ndjson")


@app.get("/dump.jsonl")
def dump():
    """Where everything used to be one file. It grew with every trace, so now there's an index."""
    return RedirectResponse("/download-data", 301)


METRICS_TTL = 60  # seconds one count is reused for, however many people have the page open
METRICS = ("traces", "turns", "model_turns", "tokens", "bytes", "users")  # turns are the person's; model_turns the model's
_metrics: dict = {"at": 0.0, "data": None}


def metrics_data() -> dict:
    """What came in during each hour since the first account was made: the traces that are
    public now, by the hour each was published, with their turns, tokens and bytes, and
    accounts by the hour each was made. The page adds the hours up. A trace that's deleted
    or hidden later leaves the hour it came in, so these are counts of what's here now."""
    now = time.time()
    if _metrics["data"] is None or not 0 <= now - _metrics["at"] < METRICS_TTL:
        # Postgres rounds a cast to integer, so it's told to round down; SQLite's cast already does
        hour = "floor({}/3600)" if db.pg else "cast({}/3600 as integer)"
        with db() as c:
            traces = c.execute(f"""select {hour.format('published')} as h, count(*) as n, coalesce(sum(n_turns),0) as turns,
                coalesce(sum(n_model_turns),0) as model_turns, coalesce(sum(n_tokens),0) as tokens, coalesce(sum(bytes),0) as size
                from items where published is not null and dead=0 group by 1""").fetchall()
            users = c.execute(f"select {hour.format('created')} as h, count(*) as n from users group by 1").fetchall()
        hours = [int(r["h"]) for r in traces + users]
        first, last = min(hours + [int(now // 3600)]), max(hours + [int(now // 3600)])
        d = {k: [0] * (last - first + 1) for k in METRICS}
        for r in traces:
            i = int(r["h"]) - first
            d["traces"][i], d["turns"][i], d["model_turns"][i] = int(r["n"]), int(r["turns"]), int(r["model_turns"])
            d["tokens"][i], d["bytes"][i] = int(r["tokens"]), int(r["size"])
        for r in users:
            d["users"][int(r["h"]) - first] = int(r["n"])
        _metrics.update(at=now, data={"start": first * 3600, "now": int(now), **d})
    return _metrics["data"]


@app.get("/progress", response_class=HTMLResponse)
def progress_page(request: Request):
    d = metrics_data()
    with db() as c:
        return render(request, "progress.html", c, data=d, totals={k: sum(d[k]) for k in METRICS})


@app.get("/metrics")
def old_metrics_page():
    return RedirectResponse("/progress", 301)  # what the page was called before


@app.get("/metrics.json")
def metrics_json():
    return JSONResponse(metrics_data(), headers={"Cache-Control": "no-store"})


def write_export() -> int:
    """Write the index to the store, gzipped. It replaces the last one, so deleted and
    hidden traces drop out."""
    import gzip
    import tempfile
    n = 0
    with tempfile.TemporaryFile() as f:
        with gzip.GzipFile(fileobj=f, mode="wb", mtime=0) as gz:
            for line in index_lines(os.environ.get("CP_SITE_URL", "").rstrip("/")):
                gz.write(line.encode())
                n += 1
        f.seek(0)
        store.put_file(INDEX_KEY, f, "application/gzip")
    return n


_export_due = threading.Event()


def _housekeeping():
    """Runs in the background of a live server, once at start and then every hour.
    Drafts past their seven days are deleted, so that promise doesn't wait for the next
    upload, and so are uploads that never became a draft. With a public bucket, the
    index is rewritten daily, and a few minutes after a trace is published, deleted or
    hidden, so a takedown reaches it too."""
    global SOURCE_OK, PYPI_OK
    exported = reminded = 0.0
    try:  # the one big file from before there was an index; it would keep deleted traces around
        store.delete("exports/all.jsonl.gz")
    except Exception:
        pass
    while True:
        try:  # every round and not only the first: a release still running beside this one saves traces without the newest counts
            n = 0
            while True:  # a few in each transaction, so a publish never waits long for a row held here
                with db() as c:
                    more = backfill(c, 25)
                n += more
                if not more:
                    break
            if n:
                print(f"counted turns and tokens for {n} earlier traces", file=sys.stderr, flush=True)
        except Exception as e:
            print(f"counting earlier traces failed: {e!r}", file=sys.stderr, flush=True)
        SOURCE_OK = SOURCE_OK or source_is_public()
        PYPI_OK = PYPI_OK or (SITE_NAME == "commontraces" and on_pypi())
        try:
            with db() as c:
                cleanup(c)
            if hasattr(store, "sweep"):
                # Uploads that were sent to the bucket and never saved as a draft. A lifecycle
                # rule on the bucket does the same; this doesn't depend on someone having set it.
                gone = store.sweep("incoming/", 86400)
                if gone:
                    print(f"removed {gone} abandoned uploads", file=sys.stderr, flush=True)
        except Exception as e:  # the next round tries again
            print(f"cleanup failed: {e!r}", file=sys.stderr, flush=True)
        if time.time() - reminded >= 3300:  # this loop also wakes after a takedown; reminders keep to once an hour
            reminded = time.time()
            try:
                sent = send_reminders()
                if sent:
                    print(f"sent {sent} reminder{'' if sent == 1 else 's'}", file=sys.stderr, flush=True)
            except Exception as e:
                print(f"reminders failed: {type(e).__name__}", file=sys.stderr, flush=True)
        if PUBLIC_URL and EXPORT_HOURS > 0 and (_export_due.is_set() or time.time() - exported >= EXPORT_HOURS * 3600):
            _export_due.clear()
            try:
                print(f"index: wrote {write_export()} traces", file=sys.stderr, flush=True)
                exported = time.time()
            except Exception as e:
                print(f"export failed: {e!r}", file=sys.stderr, flush=True)
        if _export_due.wait(3600):
            time.sleep(300)  # several takedowns in a row make one export


@app.get("/user/{name}", response_class=HTMLResponse)
def user(request: Request, name: str):
    with db() as c:
        u = c.execute("select * from users where name=?", (name,)).fetchone()
        if not u:
            raise HTTPException(404)
        me = current_user(request, c)
        own = bool(me and me["id"] == u["id"])
        # What someone has shared is theirs to see and nobody else's. There's no setting for it.
        items = c.execute(item_row_sql("i.user_id=? and i.dead=0").replace("i.dead, i.user_id", "i.dead, i.user_id, i.prompts, i.auto")
                          + " order by i.created desc limit 200", (u["id"],)).fetchall() if own else []
        drafts = [dict(it, asked=asked_below(it)) for it in items if it["published"] is None]
        items = [it for it in items if it["published"] is not None]
        if own:
            looked(c, u)
        stats = contributions(c, u["id"]) if own else None
        tokens = c.execute("select id, label, created, last_used from tokens where user_id=? order by created desc",
                           (u["id"],)).fetchall() if own else []
        if own and u["api_token"]:
            tokens = list(tokens) + [{"id": 0, "label": "token made before devices", "created": u["created"], "last_used": None}]
        flagged = c.execute(item_row_sql("i.dead=1 or i.flags>0") + " order by i.dead, i.flags desc, i.id desc limit 200"
                            ).fetchall() if own and u["is_admin"] else None
        if stats:
            stats["tokens_about"] = ct.how_big(stats["tokens"])
        return render(request, "user.html", c, u=u, items=items, drafts=drafts, stats=stats, own=own, tokens=tokens, flagged=flagged,
                      steps=start_steps(c, u) if own else None,
                      changed=own and request.query_params.get("changed") == "password",
                      email_note=request.query_params.get("email") if own else None)


def asked_of(it) -> list:
    """What the person asked for in a trace, as [step, words] (see ct.asked), kept with a draft."""
    try:
        rows = json.loads(it["prompts"] or "[]")
    except ValueError:
        return []
    return [r for r in rows if isinstance(r, list) and len(r) == 2] if isinstance(rows, list) else []


def asked_below(it) -> list:
    """The same, for the list of drafts, where each one's title is right above. A draft named
    after its first request doesn't show that request a second time."""
    rows = asked_of(it)
    title = re.sub(r"\s+", " ", it["title"] or "").rstrip(" .…").lower()
    return rows[1:] if rows and title and rows[0][1].lower().startswith(title) else rows


def looked(c, u):
    """The owner has opened their drafts. A machine that uploads drafts by itself is
    stopped when that hasn't happened in two weeks (see auto_room), and this starts it again."""
    if u["auto_from"]:
        c.execute("update users set auto_from=null where id=?", (u["id"],))


def start_steps(c, u) -> dict:
    """How far someone is through getting started, for the checklist on their own page."""
    logged_in = bool(u["api_token"]) or bool(c.execute("select 1 from tokens where user_id=?", (u["id"],)).fetchone())
    uploaded = bool(c.execute("select 1 from items where user_id=?", (u["id"],)).fetchone())
    published = bool(c.execute("select 1 from items where user_id=? and published is not null", (u["id"],)).fetchone())
    return {"login": logged_in, "upload": uploaded, "publish": published}


@app.post("/user/token")
def make_token(request: Request, csrf: str = Form(""), label: str = Form("")):
    with db() as c:
        u = require_user(request, c, csrf)
        tok = new_token(c, u["id"], label.strip() or "made on the website")
        return render(request, "token.html", c, token=tok)


@app.post("/user/token/{tid:int}/revoke")
def revoke_token(request: Request, tid: int, csrf: str = Form("")):
    with db() as c:
        u = require_user(request, c, csrf)
        c.execute("delete from tokens where id=? and user_id=?", (tid, u["id"]))
        c.execute("update users set api_token=null where id=? and ?=0", (u["id"], tid))
        return RedirectResponse("/account", 303)


@app.get("/account")
def account(request: Request):
    with db() as c:
        u = current_user(request, c)
        if not u:
            return RedirectResponse("/login?next=/account", 303)
        return user(request, u["name"])


@app.post("/user/password")
def set_password(request: Request, old: str = Form(""), new: str = Form(""), csrf: str = Form("")):
    """Change your password. Your other browsers are logged out. Devices keep their
    tokens, which the account page lists and removes."""
    if limited("pw:" + client_ip(request), 10, 3600):
        raise HTTPException(429, "too many tries, wait an hour")
    with db() as c:
        u = require_user(request, c, csrf)
        if not check_pw(old, u["pw"]):
            raise HTTPException(400, "that isn't your current password")
        if len(new) < 8:
            raise HTTPException(400, "use at least 8 characters for the password")
        c.execute("update users set pw=? where id=?", (hash_pw(new), u["id"]))
        c.execute("delete from sessions where user_id=? and token not in (?,?)", (u["id"], *session_keys(request.cookies.get("s", ""))))
        return RedirectResponse("/account?changed=password", 303)


@app.get("/faq", response_class=HTMLResponse)
def faq(request: Request):
    with db() as c:
        return render(request, "faq.html", c)


# The version of the terms at /terms. An account keeps the version its owner agreed to
# and when, so a change to the terms shows who agreed to which. Change it with the page.
TERMS_VERSION = "1"
TERMS_DATE = "December 20, 2026"  # when that version took effect; change the two together


@app.get("/terms", response_class=HTMLResponse)
def terms_page(request: Request):
    with db() as c:
        return render(request, "terms.html", c, terms_version=TERMS_VERSION, terms_date=TERMS_DATE)


@app.get("/contribute", response_class=HTMLResponse)
def contribute_page(request: Request):
    """The same steps as the home page, then the upload form."""
    with db() as c:
        if not current_user(request, c):
            return RedirectResponse("/login?next=/contribute", 303)
        return render(request, "contribute.html", c, model=browser_model())


def browser_model() -> dict:
    """The privacy model the upload page runs: the cli's own, at the same fixed version.
    mb is what a browser downloads the first time: the model with its tokenizer, and
    about 5 MB of the library that runs it."""
    m = ct.KNOWN_MODELS[ct.DEFAULT_MODEL]
    return {"repo": ct.DEFAULT_MODEL, "revision": m["revision"], "file": m["file"][:-len(".onnx")],
            "mb": round((m["bytes"] + 5_000_000) / 5e6) * 5}


@app.get("/submit")
def submit_page():
    return RedirectResponse("/contribute", 301)  # what the page was called before


@app.get("/robots.txt")
def robots(request: Request):
    return PlainTextResponse("User-agent: *\n" + "".join(f"Disallow: {x}\n" for x in (
        "/api/", "/login", "/logout", "/account", "/contribute", "/submit", "/device", "/user/", "/search", "/dl/")) +
        f"Sitemap: {site_url(request)}/sitemap.xml\n")


@app.get("/sitemap.xml")
def sitemap(request: Request):
    base = site_url(request)
    with db() as c:
        rows = c.execute("""select id, pid, published from items where published is not null and dead=0
            order by published desc limit 45000""").fetchall()
    urls = [f"<url><loc>{base}{x}</loc></url>" for x in ("/", "/browse", "/progress", "/faq", "/download-data", "/terms")]
    urls += [f"<url><loc>{base}/item/{ref(r)}</loc><lastmod>{time.strftime('%Y-%m-%d', time.gmtime(r['published']))}</lastmod></url>"
             for r in rows]
    return Response('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                    + "\n".join(urls) + "\n</urlset>\n", media_type="application/xml")


@app.get("/favicon.ico")
def favicon():
    return FileResponse(ROOT / "static" / "favicon.png", media_type="image/png", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/rules.json")
def rules():
    return JSONResponse(ct.rules_json())


# The cli as it was when the site started, which is the copy `ct` was imported from. It's
# served from memory so that the version, the hash and the file a cli downloads always agree.
CLI_BYTES = (ROOT.parent / "cli" / "commontraces.py").read_bytes()
CLI_SHA = hashlib.sha256(CLI_BYTES).hexdigest()


@app.get("/commontraces.py")
def cli_file():
    return Response(CLI_BYTES, media_type="text/x-python", headers={"Cache-Control": "no-cache"})


@app.get("/api/cli")
def api_cli():
    """What the cli asks once a day to keep itself current: the version served at
    /commontraces.py, and its hash, which the cli checks its download against."""
    return {"version": ct.__version__, "sha256": CLI_SHA}


# ---------------------------------------------------------------------------
# accounts
# ---------------------------------------------------------------------------
NAME_RX = re.compile(r"^[A-Za-z0-9_\-]{2,20}$")


def safe_next(next: str) -> str:
    """Where to go after logging in: a path on this site, never another site."""
    return next if next.startswith("/") and not next.startswith("//") and "\\" not in next else "/"


def login_error(msg: str, next: str = "/"):
    """Back to the login page with a message, keeping where the visitor was headed
    (the device page, when they came from `commontraces login`)."""
    q = {"err": msg}
    if safe_next(next) != "/":
        q["next"] = safe_next(next)
    return RedirectResponse("/login?" + urllib.parse.urlencode(q), 303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "/", err: str = ""):
    with db() as c:
        return render(request, "login.html", c, next=safe_next(next), err=err)


def start_session(c, uid: int, next: str):
    tok = secrets.token_urlsafe(32)  # the browser holds this; the table holds its hash
    c.execute("insert into sessions values(?,?,?)", (token_hash(tok), uid, time.time()))
    r = RedirectResponse(safe_next(next), 303)
    r.set_cookie("s", tok, httponly=True, samesite="lax", max_age=365 * 86400,
                 secure=os.environ.get("CP_SECURE") == "1")
    return r


@app.post("/login")
def login(request: Request, name: str = Form(...), pw: str = Form(...), next: str = Form("/")):
    ip = client_ip(request)
    if limited("login:" + ip, 20, 3600):
        return login_error("too many tries, wait an hour", next)
    with db() as c:
        u = c.execute("select * from users where lower(name)=lower(?)", (name.strip(),)).fetchone()
        if not u or not check_pw(pw, u["pw"]):
            return login_error("wrong name or password", next)
        note(request, "logged_in")
        return start_session(c, u["id"], next)


def human(token: str, ip: str) -> bool:
    """Ask Cloudflare Turnstile whether the sign-up form was filled in by a person."""
    if not TURNSTILE_SECRET:
        return True
    import urllib.parse
    import urllib.request
    data = urllib.parse.urlencode({"secret": TURNSTILE_SECRET, "response": token, "remoteip": ip}).encode()
    try:
        with urllib.request.urlopen("https://challenges.cloudflare.com/turnstile/v0/siteverify", data, timeout=10) as r:
            return bool(json.load(r).get("success"))
    except (OSError, ValueError):
        return False


@app.post("/signup")
def signup(request: Request, name: str = Form(...), pw: str = Form(...), next: str = Form("/"),
           email: str = Form(""), news: str = Form(""), terms: str = Form(""),
           cf_turnstile_response: str = Form("", alias="cf-turnstile-response")):
    ip = client_ip(request)
    name = name.strip()
    email = email.strip() if mail.on() else ""  # with no way to send mail, the form doesn't ask and nothing is kept
    if not NAME_RX.match(name):
        return login_error("names are 2-20 letters, digits, - or _", next)
    if len(pw) < 8:
        return login_error("use at least 8 characters for the password", next)
    if email and not good_email(email):
        return login_error("that doesn't look like an email address. Leave it empty if you'd rather not give one", next)
    if terms != "yes":  # before the limit below: a box left unticked isn't an account made
        return login_error("tick the box to agree to the terms", next)
    if limited("signup:" + ip, 5, 86400):
        return login_error("too many new accounts from here today", next)
    if not human(cf_turnstile_response, ip):
        return login_error("the bot check didn't pass, try again", next)
    with db() as c:
        if c.execute("select 1 from users where lower(name)=lower(?)", (name,)).fetchone():
            return login_error("that name is taken", next)
        first = c.execute("select count(*) from users").fetchone()[0] == 0
        now = time.time()
        uid = c.execute("insert into users(name, pw, created, is_admin, email, email_news, terms_version, terms_at) "
                        "values(?,?,?,?,?,?,?,?) returning id",
                        (name, hash_pw(pw), now, int(first), email or None, int(bool(email and news)), TERMS_VERSION, now)).fetchone()["id"]
        if email and mail_room(request, uid, email):  # past the limit, the account page can send the link later
            send_confirm(request, c.execute("select * from users where id=?", (uid,)).fetchone())
        note(request, "signed_up", gave_email=bool(email))
        # New accounts land on their own page, which walks them through the first upload.
        return start_session(c, uid, next if next.startswith("/device") else "/account")


@app.get("/logout")
def logout(request: Request):
    with db() as c:
        c.execute("delete from sessions where token in (?,?)", session_keys(request.cookies.get("s", "")))
    r = RedirectResponse("/", 303)
    r.delete_cookie("s")
    return r

# ---------------------------------------------------------------------------
# email, which nobody has to give
#
# An account can have an address on it. Once its owner has confirmed it, the site
# sends a link there when they forget their password, and, only if they ticked the
# box, a reminder after a month without an upload, and news about the project. It is never shown.
#
# The links in these mails are signed with the site's secret and kept nowhere. Each
# is tied to the thing it changes, so it stops working once it has done its job.
# ---------------------------------------------------------------------------
EMAIL_RX = re.compile(r"^[^@\s<>\"',;]+@[^@\s<>\"',;]+\.[^@\s<>\"',;.]{2,}$")
MAIL_LIFE = {"confirm": 3 * 86400, "reset": 3600, "stop": 0}  # how long a mailed link works; 0 is for good
REMIND_EVERY = 30 * 86400  # a reminder goes out this long after the last upload, or the last reminder
REMIND_TIMES = 3           # and after this many in a row with no upload in between, they stop
REMIND_BATCH = 2           # reminders per hourly round, which leaves half of a 100-a-day mail plan for links people wait on


def good_email(email: str) -> bool:
    return len(email) <= 254 and bool(EMAIL_RX.match(email))


def _mail_mac(kind: str, u, exp: int) -> str:
    # A reset link dies when the password changes. The others die when the address does.
    bound = u["pw"] if kind == "reset" else (u["email"] or "").lower()
    return hmac.new(SECRET.encode(), f"{kind}.{u['id']}.{exp}.{bound}".encode(), "sha256").hexdigest()[:40]


def mail_token(kind: str, u) -> str:
    exp = int(time.time()) + MAIL_LIFE[kind] if MAIL_LIFE[kind] else 0
    return f"{kind}.{u['id']}.{exp}.{_mail_mac(kind, u, exp)}"


def mail_user(c, kind: str, tok: str):
    """The account a mailed link is for. None when the link is wrong, too old, or has
    already done what it was for."""
    parts = tok.split(".")
    if len(parts) != 4 or parts[0] != kind or not (parts[1].isdigit() and parts[2].isdigit()) or len(parts[1]) > 12 or len(parts[2]) > 12:
        return None
    exp = int(parts[2])
    if bool(exp) != bool(MAIL_LIFE[kind]) or (exp and exp < time.time()):
        return None
    u = c.execute("select * from users where id=?", (int(parts[1]),)).fetchone()
    if not u or not u["email"] or (kind == "reset" and not u["email_ok"]):
        return None
    return u if hmac.compare_digest(parts[3], _mail_mac(kind, u, exp)) else None


def mail_out(to: str, subject: str, text: str, headers: dict | None = None):
    """Hand a message to the mail service without making the visitor wait for it."""
    threading.Thread(target=mail.send, args=(to, subject, text, headers), daemon=True).start()


def confirm_mail(base: str, u) -> tuple[str, str]:
    also = (" Because you ticked the box, we'll also send a reminder if you haven't uploaded in a month, and occasional project news."
            if u["email_news"] else "")
    return (f"Confirm your email for {SITE_NAME}",
            f"Someone, probably you, added this address to the {SITE_NAME} account \"{u['name']}\".\n\n"
            f"To confirm it, open this link:\n{base}/confirm?t={mail_token('confirm', u)}\n\n"
            f"We'll use this address for password resets.{also}\n\n"
            "The link works for three days. If this wasn't you, do nothing, and we won't use the address.\n")


def reset_mail(base: str, u) -> tuple[str, str]:
    return (f"Reset your {SITE_NAME} password",
            f"Someone, probably you, asked to reset the password for the {SITE_NAME} account \"{u['name']}\".\n\n"
            f"To choose a new password, open this link:\n{base}/reset?t={mail_token('reset', u)}\n\n"
            "The link works once, for one hour. If this wasn't you, do nothing, and your password stays as it is.\n")


def stop_link(base: str, u) -> tuple[str, dict]:
    """The link that ends the reminders and news for one address, and the headers that
    put a mail program's own unsubscribe button on it."""
    link = f"{base}/unsubscribe?t={mail_token('stop', u)}"
    return link, {"List-Unsubscribe": f"<{link}>", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}


def reminder_mail(base: str, u) -> tuple[str, str, dict]:
    link, headers = stop_link(base, u)
    return (f"A reminder from {SITE_NAME}",
            f"You haven't uploaded to {SITE_NAME} in a month, and you asked for a reminder.\n\n"
            "If you have coding-agent sessions to share, run `commontraces` and pick some. "
            "They upload as private drafts, and nothing is public until you publish it.\n\n"
            f"To stop these emails, open this link:\n{link}\n", headers)


def mail_room(request: Request, uid: int, email: str) -> bool:
    """Whether one more link may be mailed now. There's a limit for each account, for each
    address and for each visitor, so the site can't be used to fill someone's inbox."""
    to = hashlib.sha256(email.lower().encode()).hexdigest()[:16]
    return not (limited(f"mail:{uid}", 5, 3600) or limited("mailto:" + to, 5, 3600)
                or limited("mailfrom:" + client_ip(request), 10, 3600))


def send_confirm(request: Request, u):
    mail_out(u["email"], *confirm_mail(site_url(request), u))


def reminders_due(c) -> list:
    """Take the accounts whose reminder is due, marking each one reminded as it's taken,
    so a second round, or a second copy of the server, doesn't take it again."""
    now = time.time()
    rows = c.execute("""select * from users where email_ok=1 and email_news=1 and email is not null and news_at is not null
        and news_at < ? and coalesce(news_n, 0) < ? order by news_at limit ?""",
                     (now - REMIND_EVERY, REMIND_TIMES, REMIND_BATCH)).fetchall()
    return [u for u in rows if c.execute("update users set news_at=?, news_n=coalesce(news_n, 0)+1 where id=? and news_at < ?",
                                         (now, u["id"], now - REMIND_EVERY)).rowcount]


def send_reminders() -> int:
    base = os.environ.get("CP_SITE_URL", "").rstrip("/")  # there's no request here to read the address from
    if not (mail.on() and base):
        return 0
    with db() as c:
        due = reminders_due(c)
    return sum(mail.send(u["email"], *reminder_mail(base, u)) for u in due)


def mail_page(request: Request, c, kind: str, title: str, **ctx):
    r = render(request, "mail.html", c, kind=kind, title=title, **ctx)
    r.headers["Referrer-Policy"] = "no-referrer"  # these addresses hold a link from a mail
    r.headers["Cache-Control"] = "no-store"
    return r


@app.post("/user/email")
def set_email(request: Request, email: str = Form(""), news: str = Form(""), pw: str = Form(""), csrf: str = Form("")):
    """Put an address on your account, change it, or take it off. A new address needs
    your password, since whoever holds the address can reset it."""
    if not mail.on():
        raise HTTPException(404)
    with db() as c:
        u = require_user(request, c, csrf)
        email = email.strip()
        if not email:
            c.execute("update users set email=null, email_ok=0, email_news=0, news_at=null, news_n=0 where id=?", (u["id"],))
            return RedirectResponse("/account?email=removed#email", 303)
        if email.lower() == (u["email"] or "").lower():  # the same address: only the box changed
            c.execute("update users set email_news=?, news_at=?, news_n=0 where id=?", (int(bool(news)), time.time(), u["id"]))
            return RedirectResponse("/account?email=saved#email", 303)
        if not good_email(email):
            raise HTTPException(400, "that doesn't look like an email address")
        if limited("pw:" + client_ip(request), 10, 3600):
            raise HTTPException(429, "too many tries, wait an hour")
        if not check_pw(pw, u["pw"]):
            raise HTTPException(400, "changing the address takes your current password, and that isn't it")
        if not mail_room(request, u["id"], email):
            raise HTTPException(429, "we've sent a few emails already; try again in an hour")
        c.execute("update users set email=?, email_ok=0, email_news=?, news_at=?, news_n=0 where id=?",
                  (email, int(bool(news)), time.time(), u["id"]))
        send_confirm(request, c.execute("select * from users where id=?", (u["id"],)).fetchone())
        return RedirectResponse("/account?email=sent#email", 303)


@app.post("/user/email/again")
def email_again(request: Request, csrf: str = Form("")):
    with db() as c:
        u = require_user(request, c, csrf)
        if mail.on() and u["email"] and not u["email_ok"]:
            if not mail_room(request, u["id"], u["email"]):
                raise HTTPException(429, "we've sent a few emails already; try again in an hour")
            send_confirm(request, u)
        return RedirectResponse("/account?email=sent#email", 303)


# Opening a link from a mail only shows a page with a button. Mail programs and
# scanners open links by themselves, and that mustn't confirm or stop anything.
@app.get("/confirm", response_class=HTMLResponse)
def confirm_page(request: Request, t: str = ""):
    with db() as c:
        u = mail_user(c, "confirm", t)
        return mail_page(request, c, "confirm", "Confirm your email", t=t, u=u, done=bool(u and u["email_ok"]))


@app.post("/confirm", response_class=HTMLResponse)
def confirm(request: Request, t: str = Form("")):
    with db() as c:
        u = mail_user(c, "confirm", t)
        if u and not u["email_ok"]:
            c.execute("update users set email_ok=1, news_at=?, news_n=0 where id=?", (time.time(), u["id"]))
        return mail_page(request, c, "confirm", "Confirm your email", t=t, u=u, done=bool(u))


@app.get("/unsubscribe", response_class=HTMLResponse)
def unsubscribe_page(request: Request, t: str = ""):
    with db() as c:
        return mail_page(request, c, "stop", "Stop these emails", t=t, u=mail_user(c, "stop", t), done=False)


@app.post("/unsubscribe", response_class=HTMLResponse)
def unsubscribe(request: Request, t: str = "", form_t: str = Form("", alias="t")):
    """The button on that page, and the unsubscribe button of a mail program, which posts
    to the address in the mail's List-Unsubscribe header with the link's own query."""
    with db() as c:
        u = mail_user(c, "stop", form_t or t)
        if u:
            c.execute("update users set email_news=0 where id=?", (u["id"],))
        return mail_page(request, c, "stop", "Stop these emails", t="", u=u, done=bool(u))


@app.get("/forgot", response_class=HTMLResponse)
def forgot_page(request: Request, sent: str = "", err: str = ""):
    if not mail.on():
        raise HTTPException(404)
    with db() as c:
        return mail_page(request, c, "forgot", "Reset your password", sent=bool(sent), err=err)


@app.post("/forgot")
def forgot(request: Request, who: str = Form("")):
    """Send a reset link to the confirmed address of the account named, or of the accounts
    with that address. The answer is the same whether or not there is one, so this
    can't be used to find out who has an account."""
    if not mail.on():
        raise HTTPException(404)
    if limited("forgot:" + client_ip(request), 5, 3600):
        return RedirectResponse("/forgot?" + urllib.parse.urlencode({"err": "too many tries from here, wait an hour"}), 303)
    who = who.strip()[:254]
    with db() as c:
        col = "email" if "@" in who else "name"
        rows = c.execute(f"select * from users where lower({col})=lower(?) and email_ok=1 and email is not null limit 3", (who,)).fetchall() if who else []
        for u in rows:
            if mail_room(request, u["id"], u["email"]):
                mail_out(u["email"], *reset_mail(site_url(request), u))
    return RedirectResponse("/forgot?sent=1", 303)


@app.get("/reset", response_class=HTMLResponse)
def reset_page(request: Request, t: str = ""):
    with db() as c:
        return mail_page(request, c, "reset", "Choose a new password", t=t, u=mail_user(c, "reset", t))


@app.post("/reset")
def reset(request: Request, t: str = Form(""), new: str = Form("")):
    """Set a new password from a mailed link. Every browser is logged out but this one.
    Machines logged in with `commontraces login` keep their tokens, as when a password
    is changed from the account page."""
    if limited("pw:" + client_ip(request), 10, 3600):
        raise HTTPException(429, "too many tries, wait an hour")
    with db() as c:
        u = mail_user(c, "reset", t)
        if not u:
            return mail_page(request, c, "reset", "Choose a new password", t="", u=None)
        if len(new) < 8:
            return mail_page(request, c, "reset", "Choose a new password", t=t, u=u, err="use at least 8 characters for the password")
        c.execute("update users set pw=? where id=?", (hash_pw(new), u["id"]))
        c.execute("delete from sessions where user_id=?", (u["id"],))
        return start_session(c, u["id"], "/account?changed=password")


# ---------------------------------------------------------------------------
# logging in from the cli (device flow, as in `gh auth login`)
#
# The cli asks for a code, shows it, and polls. You approve it on this site from
# any browser, so it works over ssh and on machines with no browser at all.
# Nothing listens on the cli's machine and no token ever goes through a URL.
# ---------------------------------------------------------------------------
DEVICE_TTL = 15 * 60
CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"  # no vowels, so codes never spell words


def norm_code(code: str) -> str:
    c = re.sub(r"[^A-Z]", "", code.upper())
    return f"{c[:4]}-{c[4:8]}" if len(c) == 8 else ""


async def body_of(request: Request) -> bytes:
    """What an API call sent, read before its endpoint starts. That lets the endpoint be
    an ordinary function, which the server runs in a thread of its own. As `async def`
    these ran on the one thread that answers everybody, so while an upload was checked
    (seconds) or published (a wait on the bucket) every page on the site waited too."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_BYTES + 100_000:  # before reading it all in
        raise HTTPException(413, TOO_BIG)
    body = await request.body()
    if len(body) > MAX_BYTES + 100_000:
        raise HTTPException(413, TOO_BIG)
    return body


# One upload is checked or published at a time, as it always was; the difference is that
# pages are answered meanwhile. The next few wait for their turn. Past WAITING of them the
# site says it's busy, because a thread that waits is a thread no page can use.
WAITING = 12
TURN_WAIT = 30.0  # seconds: the cli gives a call 60
BUSY = "the site is busy with other uploads; try again in a minute"
_turn, _waiting = threading.Lock(), threading.BoundedSemaphore(WAITING)


@contextlib.contextmanager
def in_turn():
    if not _waiting.acquire(blocking=False):
        raise HTTPException(429, BUSY)
    try:
        mine = _turn.acquire(timeout=TURN_WAIT)
    finally:
        _waiting.release()
    if not mine:
        raise HTTPException(429, BUSY)
    try:
        yield
    finally:
        _turn.release()


@app.post("/api/device")
def device_start(request: Request, body: bytes = Depends(body_of)):
    if limited("device:" + client_ip(request), 30, 3600):
        raise HTTPException(429, "too many login attempts from here; wait a bit")
    try:
        label = str(json.loads(body).get("label") or "")
    except (ValueError, json.JSONDecodeError, AttributeError):
        label = ""
    label = re.sub(r"[^\w .@:()/\-]", "", label)[:80] or "commontraces cli"
    code = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("delete from devices where created < ?", (time.time() - DEVICE_TTL,))
        for _ in range(5):
            user_code = norm_code("".join(secrets.choice(CODE_ALPHABET) for _ in range(8)))
            if not c.execute("select 1 from devices where user_code=?", (user_code,)).fetchone():
                break
        c.execute("insert into devices(code_hash, user_code, label, created) values(?,?,?,?)",
                  (token_hash(code), user_code, label, time.time()))
    return {"device_code": code, "user_code": user_code, "verification_path": "/device",
            "verification_path_complete": f"/device?code={user_code}", "interval": 2, "expires_in": DEVICE_TTL}


@app.post("/api/device/token")
def device_token(request: Request, body: bytes = Depends(body_of)):
    try:
        code = str(json.loads(body).get("device_code") or "")
    except (ValueError, json.JSONDecodeError, AttributeError):
        code = ""
    with db() as c:
        d = c.execute("select * from devices where code_hash=?", (token_hash(code),)).fetchone()
        if not d or time.time() - d["created"] > DEVICE_TTL:
            return JSONResponse({"error": "expired"}, status_code=410)
        if d["denied"]:
            c.execute("delete from devices where code_hash=?", (d["code_hash"],))
            return JSONResponse({"error": "denied"}, status_code=403)
        if not d["user_id"]:
            return JSONResponse({"error": "pending"}, status_code=428)
        # Approved. Make the token now and hand it over once; we only ever store its hash.
        c.execute("delete from devices where code_hash=?", (d["code_hash"],))
        name = c.execute("select name from users where id=?", (d["user_id"],)).fetchone()["name"]
        note(request, "cli_logged_in")
        return {"token": new_token(c, d["user_id"], d["label"]), "name": name}


def pending_device(c, code: str):
    code = norm_code(code)
    if not code:
        return None
    d = c.execute("select * from devices where user_code=?", (code,)).fetchone()
    if not d or d["user_id"] or d["denied"] or time.time() - d["created"] > DEVICE_TTL:
        return None
    return d


@app.get("/device", response_class=HTMLResponse)
def device_page(request: Request, code: str = ""):
    with db() as c:
        if not current_user(request, c):
            nxt = "/device" + (f"?code={norm_code(code)}" if norm_code(code) else "")
            return RedirectResponse("/login?next=" + urllib.parse.quote(nxt, safe=""), 303)
        return render(request, "device.html", c, code=norm_code(code) or code[:9], d=pending_device(c, code),
                      tried=bool(code), done="")


@app.post("/device", response_class=HTMLResponse)
def device_answer(request: Request, code: str = Form(""), action: str = Form(""), csrf: str = Form("")):
    with db() as c:
        u = require_user(request, c, csrf)
        if limited(f"device-answer:{u['id']}", 30, 3600):
            raise HTTPException(429, "too many tries; wait a bit")
        d = pending_device(c, code)
        if not d:
            return render(request, "device.html", c, code=code[:9], d=None, tried=True, done="")
        if action == "approve":
            c.execute("update devices set user_id=? where code_hash=?", (u["id"], d["code_hash"]))
            done = "approved"
        else:
            c.execute("update devices set denied=1 where code_hash=?", (d["code_hash"],))
            done = "denied"
        note(request, "cli_login_" + done)
        return render(request, "device.html", c, code=d["user_code"], d=None, tried=False, done=done)


# ---------------------------------------------------------------------------
# installing the cli
# ---------------------------------------------------------------------------
def site_url(request: Request) -> str:
    """This site's public address, for install scripts and agent instructions."""
    if os.environ.get("CP_SITE_URL"):
        return os.environ["CP_SITE_URL"].rstrip("/")
    scheme = "https" if os.environ.get("CP_SECURE") == "1" else request.url.scheme
    return f"{scheme}://{request.headers.get('host', 'localhost')}"


def build_wheel() -> tuple[str, bytes]:
    """A wheel of the one-file cli, made here so `uv tool install <url>` works without PyPI."""
    import base64
    import io
    import zipfile
    ver = ct.__version__
    dist = f"commontraces-{ver}.dist-info"
    files = {
        "commontraces.py": CLI_BYTES,
        f"{dist}/METADATA": (f"Metadata-Version: 2.1\nName: commontraces\nVersion: {ver}\n"
                             "Summary: Clean your coding-agent sessions on your own machine and share them on commontraces.org.\n"
                             "License: MIT\nRequires-Python: >=3.9\n").encode(),
        f"{dist}/WHEEL": b"Wheel-Version: 1.0\nGenerator: commontraces\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{dist}/entry_points.txt": b"[console_scripts]\ncommontraces = commontraces:main\n",
    }
    record = ""
    for name, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        record += f"{name},sha256={digest},{len(data)}\n"
    files[f"{dist}/RECORD"] = (record + f"{dist}/RECORD,,\n").encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return f"commontraces-{ver}-py3-none-any.whl", buf.getvalue()


WHEEL_NAME, WHEEL = build_wheel()


@app.get("/dl/{name}")
def wheel(name: str):
    if name != WHEEL_NAME:
        raise HTTPException(404, f"the current version is /dl/{WHEEL_NAME}")
    return Response(WHEEL, media_type="application/zip", headers={"Cache-Control": "public, max-age=86400"})


def _script(request: Request, name: str, media: str) -> PlainTextResponse:
    text = (ROOT / "install" / name).read_text()
    text = text.replace("__SITE__", site_url(request)).replace("__WHEEL__", WHEEL_NAME)
    return PlainTextResponse(text, media_type=media, headers={"Cache-Control": "no-cache"})


@app.get("/install.sh")
def install_sh(request: Request):
    return _script(request, "install.sh", "text/x-shellscript")


@app.get("/install.ps1")
def install_ps1(request: Request):
    return _script(request, "install.ps1", "text/plain")


# Which block a copy button belongs to, by the id the page gives it.
COPIED = {"tab-curl": "install (curl)", "tab-uv": "install (uv)", "tab-ps": "install (powershell)",
          "prompt": "prompt", "tui": "tui command"}


@app.post("/e")
def page_event(request: Request, n: str = Form(""), what: str = Form("")):
    """What a page tells the server so it can be counted. Today that's one thing: a copy
    button was pressed. The page only sends it when counting is on."""
    if n == "copied" and not limited("e:" + client_ip(request), 60, 3600):
        note(request, "copied", what=COPIED.get(what, "other"))
    return Response(status_code=204)


@app.get("/prompt.txt")
def prompt_txt(request: Request):
    return PlainTextResponse(agent_prompt(request) + "\n", headers={"Cache-Control": "no-cache"})


@app.get("/skill.md")
def skill_md(request: Request):
    return _script(request, "SKILL.md", "text/markdown")


# ---------------------------------------------------------------------------
# contributing
# ---------------------------------------------------------------------------
UPLOAD_TYPE = "application/x-ndjson"


def room_for(c, u, n: int):
    """Refuse an upload that would take an account past its bytes for the day. The site
    is free and public, so it mustn't be worth using as storage: a draft is gone in a
    week, and this bounds how much one account can park here in the meantime."""
    if u["is_admin"]:
        return
    used = c.execute("select coalesce(sum(bytes), 0) from items where user_id=? and created > ?",
                     (u["id"], time.time() - 86400)).fetchone()[0]
    if used + n > DAILY_BYTES:
        raise HTTPException(429, f"you've uploaded {used / 2 ** 20:.0f} MB in the last day, and the limit is "
                                 f"{DAILY_BYTES // 2 ** 20} MB. Try again tomorrow.")
    waiting = c.execute("select coalesce(sum(bytes), 0) from items where user_id=? and published is null",
                        (u["id"],)).fetchone()[0]
    if waiting + n > DAILY_BYTES:  # a draft lasts a week, and this keeps a week of them from adding up
        raise HTTPException(429, f"you have {waiting / 2 ** 20:.0f} MB of drafts waiting, and the limit is "
                                 f"{DAILY_BYTES // 2 ** 20} MB. Publish or delete some first.")


def auto_room(c, u, request: Request):
    """Refuse a draft that a machine uploads by itself (`commontraces auto on`) when nobody
    is reading them: at 20 drafts waiting, or when such drafts have been arriving for two
    weeks and their owner hasn't opened one. Opening your page starts it again. The
    status is 423, which the cli takes to mean "stop for now", not "that one failed"."""
    page = f"{site_url(request)}/user/{u['name']}"
    waiting = c.execute("select count(*) from items where user_id=? and published is null", (u["id"],)).fetchone()[0]
    if waiting >= AUTO_WAITING:
        raise HTTPException(423, f"{waiting} draft{' is' if waiting == 1 else 's are'} waiting for you at {page}, so automatic "
                                 "uploads are paused. Publish or delete some and they start again.")
    if u["auto_from"] and time.time() - u["auto_from"] > AUTO_IDLE:
        raise HTTPException(423, f"you haven't opened your drafts in two weeks, so automatic uploads are paused. "
                                 f"Open {page} and they start again.")


@app.post("/api/upload")
def api_upload(request: Request, body: bytes = Depends(body_of)):
    """Step one of a direct upload: hand out a short-lived URL for the bucket.

    The browser (or the cli) PUTs the cleaned file straight to the bucket, then calls
    /api/draft with the key. The file never passes through this server on the way in.
    Without a bucket, this returns 404 and clients send the file to /api/draft instead.
    """
    if not hasattr(store, "presign_put"):
        raise HTTPException(404, "direct uploads need a bucket")
    with db() as c:
        u = require_user(request, c)
    try:
        d = json.loads(body)
        n = int(d.get("bytes") or 0)
    except (ValueError, TypeError, AttributeError, json.JSONDecodeError):
        raise HTTPException(400, "send JSON with the file's size in bytes")
    if not 0 < n <= MAX_BYTES:
        raise HTTPException(413, TOO_BIG)
    # The cli says what it's about to send, so a copy is refused here, before the file
    # travels and without using up one of the hour's uploads. That lets someone run the
    # same batch again after it was cut short.
    sha = d.get("sha")
    if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha):
        if limited(f"have:{u['id']}", 600, 3600):
            raise HTTPException(429, "slow down a little")
        with db() as c:
            refuse_copy(c, u, sha, request)
    with db() as c:
        if d.get("auto") is True:  # a draft nobody chose: refused here, before the file travels
            auto_room(c, u, request)
        room_for(c, u, n)
    if limited(f"upload:{u['id']}", 60, 3600):
        raise HTTPException(429, "slow down a little: 60 uploads an hour")
    key = f"incoming/{u['id']}/{secrets.token_urlsafe(18)}.jsonl"
    return {"key": key, "url": store.presign_put(key, n, UPLOAD_TYPE), "headers": {"Content-Type": UPLOAD_TYPE}}


def refuse_copy(c, u, sha: str, request: Request):
    dup = c.execute("select id, pid, user_id from items where sha=?", (sha,)).fetchone()
    if dup:
        raise HTTPException(409, f"you've already uploaded this one: {site_url(request)}/item/{ref(dup)}"
                            if dup["user_id"] == u["id"] else "this exact trace is already here")


def take_upload(u, key: str) -> str:
    """Read a file the client put in the bucket, then remove it. Reading from R2 is free."""
    if not re.fullmatch(rf"incoming/{u['id']}/[A-Za-z0-9_\-]+\.jsonl", key or ""):
        raise HTTPException(400, "that upload isn't yours")
    try:
        if store.size(key) > MAX_BYTES:
            raise HTTPException(413, TOO_BIG)
        data = store.get(key)
    except HTTPException:
        store.delete(key)
        raise
    except Exception:
        raise HTTPException(400, "couldn't find that upload; try again")
    store.delete(key)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(400, "the file isn't UTF-8 text")


def clean_words(request: Request, words: list[str], what: str, trace: str = "") -> list[str]:
    """What a person wrote beside a trace, ready to be public: refused with a secret in it, like
    the trace itself, and with emails, phones and the like replaced. The cli and the upload page
    do the same before sending; this is for the ones that didn't."""
    rows = "\n".join(json.dumps({"type": "message", "message": {"role": "user", "content": w}}) for w in words if w)
    found = ct.scan_secrets(rows) or (ct.gitleaks_left(rows + "\n") if any(w and w not in trace for w in words) else None)
    if found:
        request.scope["tel_why"] = "secrets (words)"
        raise HTTPException(422, f"{what} looks like it has a secret in it ({', '.join(sorted({h['rule'] for h in found}))}). Take it out and try again.")
    return ct.clean_words(words, trace)


@app.post("/api/draft")
def api_draft(request: Request, body: bytes = Depends(body_of)):
    with db() as c:  # what can be refused quickly is, before this upload waits for its turn
        u = require_user(request, c)
        cleanup(c)
        try:
            d = json.loads(body)
        except ValueError:
            d = None
        if not isinstance(d, dict):
            raise HTTPException(400, "send a JSON object")
        title = (d.get("title") or "").strip()[:120]
        if len(title) < 4:
            raise HTTPException(400, "give it a title")
        auto = d.get("auto") is True  # the cli sent it by itself: nobody chose this session
        if auto:
            auto_room(c, u, request)
        if not d.get("key") and limited(f"upload:{u['id']}", 60, 3600):  # sent here and not to the bucket: the same limit
            raise HTTPException(429, "slow down a little: 60 uploads an hour")
    with in_turn(), db() as c:
        content = take_upload(u, str(d["key"])) if d.get("key") else d.get("content")
        if not isinstance(content, str) or not content.strip():
            raise HTTPException(400, "there's nothing in that upload")
        kind = "artifact" if d.get("kind") == "artifact" else "trace"
        if kind == "artifact" and len(content.encode()) > ARTIFACT_BYTES:
            raise HTTPException(413, "a file that isn't a session is capped at 1 MB")
        room_for(c, u, len(content.encode()))
        outcome = d.get("outcome") if d.get("outcome") in ("worked", "partly", "failed", "unsure") else "unsure"
        leftover = ct.scan_secrets(content)
        if leftover:
            request.scope["tel_why"] = "secrets (rules)"
            lines = sorted({h["line"] for h in leftover})[:10]
            raise HTTPException(422, f"this still looks like it has secrets ({', '.join(sorted({h['rule'] for h in leftover}))}) on lines {lines}. "
                                     "Redact them and try again. An older cli may not know all of these: run `commontraces update`, then clean the session again.")
        # None where gitleaks isn't installed.
        found = ct.gitleaks_left(content)
        if found:
            request.scope["tel_why"] = "secrets (gitleaks)"
            lines = sorted({h["line"] for h in found})[:10]
            msg = (f"gitleaks still finds what look like secrets ({', '.join(sorted({h['rule'] for h in found}))}) on lines {lines}. "
                   "The cli takes these out from 0.4.5 on: run `commontraces update`, then clean the session again.")
            if d.get("show_secrets") is True:  # the upload page asks, so it can take them out of the text it holds
                return JSONResponse({"error": msg, "secrets": [{"line": h["line"], "rule": h["rule"], "value": h["value"], "replace": h["replace"]}
                                                           for h in found[:500]]},
                                    status_code=422)
            raise HTTPException(422, msg)
        title, notes = clean_words(request, [title, str(d.get("notes") or "")[:4000]], "the title or the notes", content)
        harness = model = prompts = None
        n_msgs = n_tools = n_images = n_turns = n_tokens = n_model_turns = 0
        search_text = content[:100_000]
        sha = hashlib.sha256(content.encode()).hexdigest()  # what makes two uploads the same one
        if kind == "trace":
            try:
                harness, model, msgs = ct.detect_and_convert(content)
            except ValueError as e:
                raise HTTPException(400, f"couldn't read this as a trace: {e}. Upload it as an artifact instead.")
            n_msgs = len(msgs)
            n_tools = sum(len(m.get("toolCalls") or []) for m in msgs)
            if n_msgs < 2 or not any(m["role"] == "assistant" for m in msgs):
                raise HTTPException(400, "a trace needs at least one user message and one model reply")
            junk = ct.not_a_session(ct.session_text(msgs))
            if junk:
                request.scope["tel_why"] = "not a session"
                raise HTTPException(422, f"this doesn't read like an agent session: {junk}")
            harness = str(d.get("harness") or harness)[:40]
            sha = ct.msgs_sha(msgs)  # the messages, whatever the title says
            content = ct.to_sts(harness, model, msgs, title)
            pics = ct.attachments(msgs)  # checked for what they are, and capped, by detect_and_convert
            n_images = len(pics)
            prompts = json.dumps(ct.asked(msgs), ensure_ascii=False).replace("\x00", "")
            n_turns, n_tokens = measure(content, msgs)
            n_model_turns = model_turns(msgs)
            if len(content.encode()) - sum(len(a.get("data") or "") for a in pics) > ct.MAX_TEXT:
                raise HTTPException(413, TOO_BIG)
            search_text = "\n".join(m.get("content") or "" for m in msgs if m["role"] in ("user", "assistant"))[:100_000]
            if ct.scan_secrets(content):  # conversion can join split strings
                raise HTTPException(422, "secrets found after conversion; redact and try again")
        elif ct.not_a_session(content):
            raise HTTPException(422, "this reads like packed or encoded data, which the site doesn't take")
        refuse_copy(c, u, sha, request)
        # Drafts get an unguessable key; the file moves to traces/ when it's published.
        key = f"drafts/{secrets.token_urlsafe(24)}.jsonl.gz"
        storage.put_text(store, key, content)
        # The cli's own rating of the session, one word. Its reasons name folders and repos, so they stay on that machine.
        # A draft always belongs to an account, or nobody could read it. One marked anonymous
        # loses the account when it's published (see do_publish).
        new = c.execute("""insert into items(pid, user_id, kind, title, notes, outcome, harness, model, blob_key, bytes, search_text,
            n_msgs, n_tools, sha, created, anonymous, n_images, prompts, auto, n_turns, n_tokens, n_model_turns)
            values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) returning id, pid""",
            (dblib.new_pid(), u["id"], kind, title[:200], notes, outcome, harness, model, key, len(content.encode()),
             search_text.replace("\x00", ""), n_msgs, n_tools, sha, time.time(),
             int(d.get("anonymous") is True), n_images, prompts, int(auto), n_turns, n_tokens, n_model_turns)).fetchone()
        if auto and not u["auto_from"]:
            c.execute("update users set auto_from=? where id=?", (time.time(), u["id"]))
        if u["email_news"]:  # someone who just uploaded doesn't need reminding for a month
            c.execute("update users set news_at=?, news_n=0 where id=?", (time.time(), u["id"]))
        note(request, "draft_saved", kind=kind, harness=harness, auto=auto, anonymous=d.get("anonymous") is True)
        return {"id": api_id(request, new), "review_url": f"/item/{ref(new)}"}


@app.post("/item/{iid}/publish")
def publish(request: Request, iid: int = Depends(item_ref), csrf: str = Form(""), ack: str = Form(""), anonymous: str = Form("")):
    with db() as c:
        u = require_user(request, c, csrf)
    if ack != "yes":
        raise HTTPException(400, "tick the box to confirm this becomes public")
    with db() as c:
        note(request, "published", anonymous=do_publish(c, u, iid, anonymous == "yes"))
        return RedirectResponse(path_of(c, iid), 303)


@app.post("/item/{iid}/pictures")
def leave_pictures_out(request: Request, iid: int = Depends(item_ref), csrf: str = Form(""), n: str = Form("all")):
    """Take one picture, or all of them, out of a draft. Nothing reads a screenshot but
    its owner, on the draft's page, so that page is where one can be left out."""
    if n != "all" and not (n.isdigit() and 0 < int(n) <= ct.MAX_IMAGES):
        raise HTTPException(400, "which picture?")
    with db() as c:
        u = require_user(request, c, csrf)
        it = c.execute("select * from items where id=? and user_id=? and published is null and kind='trace'",
                       (iid, u["id"])).fetchone()
        if not it:
            raise HTTPException(404)
        new, msgs = ct.drop_pictures(content_of(it), None if n == "all" else {int(n)})
        sha = ct.msgs_sha(msgs)
        if c.execute("select 1 from items where sha=? and id<>?", (sha, iid)).fetchone():
            raise HTTPException(409, "without that picture, this is the same as a trace that's already here")
        storage.put_text(store, it["blob_key"], new)
        c.execute("update items set sha=?, bytes=?, n_images=?, prompts=?, n_tokens=? where id=?",
                  (sha, len(new.encode()), len(ct.attachments(msgs)), json.dumps(ct.asked(msgs), ensure_ascii=False),
                   measure(new, msgs)[1], iid))
        return RedirectResponse(path_of(c, iid), 303)


@app.post("/api/item/{iid}/publish")
def api_publish(request: Request, iid: int = Depends(item_ref), body: bytes = Depends(body_of)):
    """Publish a draft from the cli. The client must send {"confirm": "public"}. With
    "anonymous": true the trace loses its account as it goes public; left out, the
    draft is published the way it was marked when it was uploaded."""
    try:
        d = json.loads(body)
    except (ValueError, json.JSONDecodeError):
        d = {}
    if not isinstance(d, dict) or d.get("confirm") != "public":
        raise HTTPException(400, 'send {"confirm": "public"} to make this draft public')
    with db() as c:
        u = require_user(request, c)
    with in_turn(), db() as c:
        anon = do_publish(c, u, iid, d["anonymous"] if isinstance(d.get("anonymous"), bool) else None)
        it = c.execute("select id, pid from items where id=?", (iid,)).fetchone()
    note(request, "published", anonymous=anon)
    return {"id": api_id(request, it), "url": f"/item/{ref(it)}", "anonymous": anon}


@app.get("/api/me")
def api_me(request: Request):
    with db() as c:
        u = require_user(request, c, check_csrf=False)
        drafts = c.execute("""select id, pid, title, created, anonymous from items
            where user_id=? and published is null order by created desc""", (u["id"],)).fetchall()
        return {"name": u["name"],
                "drafts": [{"id": api_id(request, d), "title": d["title"], "created": d["created"], "anonymous": bool(d["anonymous"])}
                           for d in drafts],
                **contributions(c, u["id"])}


def do_publish(c, u, iid: int, anonymous: bool | None = None) -> bool:
    """Make a draft public. Returns whether it went up anonymously.

    Published anonymously, the row loses its user_id, so the database no longer says
    whose trace it is. Its owner can't delete it after that, because the site can't
    tell who the owner was; an admin still can. None means the way the draft was
    marked when it was uploaded.

    There's no count of how many an account may publish in a day. What an account can
    send is bounded in bytes, when it uploads (room_for)."""
    it = c.execute("select * from items where id=? and user_id=?", (iid, u["id"])).fetchone()
    if not it or it["published"]:
        raise HTTPException(404, "no draft with that id")
    anon = bool(it["anonymous"]) if anonymous is None else anonymous
    now = time.time()
    key = f"traces/{it['sha'][:2]}/{it['sha']}.jsonl.gz"
    if it["blob_key"] != key:
        store.copy(it["blob_key"], key)
    if anon:
        # Times are kept to the hour, so they can't be matched to the second against
        # when an account's device was last used.
        hour = now - now % 3600
        c.execute("""update items set published=?, created=?, blob_key=?, cli_privacy=null, anonymous=1, user_id=null,
            prompts=null, auto=0 where id=?""", (hour, hour, key, iid))
        c.execute("update users set anon_traces=coalesce(anon_traces, 0)+1 where id=?", (u["id"],))
    else:
        c.execute("update items set published=?, blob_key=?, cli_privacy=null, anonymous=0, prompts=null where id=?", (now, key, iid))
    if it["blob_key"] != key:
        store.delete(it["blob_key"])
    _export_due.set()  # into the index in a few minutes
    return anon


def do_delete(c, u, iid: int) -> dict:
    """Delete a draft or a published trace, with its file. Its owner can, and an admin.
    A trace published anonymously has no owner on it, so only an admin can delete that."""
    it = c.execute("select * from items where id=?", (iid,)).fetchone()
    if not it or (it["user_id"] != u["id"] and not u["is_admin"]):
        raise HTTPException(404, "no trace of yours with that id")
    c.execute("delete from comments where item_id=?", (iid,))
    c.execute("delete from flags where item_id=?", (iid,))
    c.execute("delete from items where id=?", (iid,))
    store.delete(it["blob_key"])
    if it["published"] is not None:
        _export_due.set()  # take it out of the index too
    return it


@app.post("/item/{iid}/delete")
def delete(request: Request, iid: int = Depends(item_ref), csrf: str = Form("")):
    with db() as c:
        u = require_user(request, c, csrf)
        note(request, "deleted", was="draft" if do_delete(c, u, iid)["published"] is None else "published")
        return RedirectResponse(f"/user/{u['name']}", 303)


@app.post("/api/item/{iid}/delete")
def api_delete(request: Request, iid: int = Depends(item_ref)):
    """Delete one of your traces from the cli: a draft, or one you published under your account."""
    with db() as c:
        it = do_delete(c, require_user(request, c), iid)
    note(request, "deleted", was="draft" if it["published"] is None else "published")
    return {"id": api_id(request, it), "deleted": True, "was": "draft" if it["published"] is None else "published"}


@app.post("/comment/{cid}/delete")
def delete_comment(request: Request, cid: int, csrf: str = Form("")):
    """Feedback can be removed by whoever wrote it, and by admins."""
    with db() as c:
        u = require_user(request, c, csrf)
        cm = c.execute("select id, item_id, user_id from comments where id=?", (cid,)).fetchone()
        if not cm or (cm["user_id"] != u["id"] and not u["is_admin"]):
            raise HTTPException(404)
        c.execute("delete from comments where id=?", (cid,))
        return RedirectResponse(path_of(c, cm["item_id"]) + "#comments", 303)


@app.post("/item/{iid}/comment")
def comment(request: Request, iid: int = Depends(item_ref), text: str = Form(...), step: str = Form(""), verdict: str = Form(""),
            csrf: str = Form("")):
    with db() as c:
        u = require_user(request, c, csrf)
        it = c.execute("select id, blob_key from items where id=? and published is not null and dead=0", (iid,)).fetchone()
        if not it:
            raise HTTPException(404)
        text = text.strip()[:5000]
        if not text:
            return RedirectResponse(path_of(c, iid), 303)
        if limited(f"comment:{u['id']}", 20, 3600):
            raise HTTPException(429, "slow down a little: 20 comments an hour")
        if clean_words(request, [text], "that comment") != [text]:  # the numbers go on from the trace's own
            text = clean_words(request, [text], "that comment", content_of(it))[0]
        st = int(step) if step.isdigit() else None
        vd = verdict if verdict in ("good", "bad", "fix") else None
        c.execute("insert into comments(item_id, user_id, step, verdict, text, created) values(?,?,?,?,?,?)",
                  (iid, u["id"], st, vd, text, time.time()))
        note(request, "feedback_left", verdict=vd, on_a_step=st is not None)
        return RedirectResponse(path_of(c, iid) + "#comments", 303)


@app.post("/item/{iid}/flag")
def flag(request: Request, iid: int = Depends(item_ref), csrf: str = Form("")):
    with db() as c:
        u = require_user(request, c, csrf)
        if time.time() - u["created"] < 86400 and not u["is_admin"]:
            raise HTTPException(403, "accounts can flag once they're a day old")
        it = c.execute("select user_id from items where id=? and published is not null and dead=0", (iid,)).fetchone()
        if not it or (it["user_id"] == u["id"] and not u["is_admin"]):  # only what's public, and not your own
            raise HTTPException(404)
        if c.execute("insert into flags values(?,?) on conflict do nothing", (u["id"], iid)).rowcount:
            c.execute("update items set flags=flags+1 where id=?", (iid,))
        if u["is_admin"]:
            c.execute("update items set dead=1 where id=?", (iid,))
        else:
            c.execute("update items set dead=1 where id=? and flags>=?", (iid, FLAGS_TO_HIDE))
        it = c.execute("select dead, blob_key from items where id=?", (iid,)).fetchone()
        if it["dead"]:
            if it["blob_key"].startswith("traces/"):
                # Move a hidden trace off its public address in the bucket.
                key = f"hidden/{secrets.token_urlsafe(24)}.jsonl.gz"
                store.copy(it["blob_key"], key)
                store.delete(it["blob_key"])
                c.execute("update items set blob_key=? where id=?", (key, iid))
            _export_due.set()
        note(request, "flagged", hidden=bool(it["dead"]))
        return RedirectResponse("/", 303)


@app.post("/item/{iid}/restore")
def restore(request: Request, iid: int = Depends(item_ref), csrf: str = Form("")):
    """An admin puts a hidden trace back. The accounts that flagged it can't flag it
    again, so it takes three new ones to hide it a second time."""
    with db() as c:
        u = require_user(request, c, csrf)
        it = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not u["is_admin"] or not it or not it["dead"]:
            raise HTTPException(404)
        key = it["blob_key"]
        if key.startswith("hidden/"):
            key = f"traces/{it['sha'][:2]}/{it['sha']}.jsonl.gz"
            store.copy(it["blob_key"], key)
            store.delete(it["blob_key"])
        c.execute("update items set dead=0, flags=0, blob_key=? where id=?", (key, iid))
        _export_due.set()
        return RedirectResponse(path_of(c, iid), 303)


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    if exc.status_code == 303:
        return RedirectResponse(exc.headers["Location"], 303)
    if request.url.path.startswith("/api/") or "application/json" in request.headers.get("accept", ""):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
    msg = exc.detail if isinstance(exc.detail, str) and exc.detail not in ("Not Found",) else "Not found."
    return HTMLResponse(f'<!doctype html><meta name=viewport content="width=device-width"><link rel=stylesheet href="/static/style.css?v={STATIC_V}">'
                        f'<main><p><a href="/">{SITE_NAME}</a></p><p>{_esc(msg)}</p><p><a href="javascript:history.back()">back</a></p></main>',
                        status_code=exc.status_code)


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
