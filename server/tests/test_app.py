import html, json, os, re, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
os.environ["CP_DATA_DIR"] = tempfile.mkdtemp()
from fastapi.testclient import TestClient
import app as A
import commontraces as ct

def trace(extra=""):
    rows = [{"type":"user","sessionId":"s","uuid":"1","cwd":"/Users/jane/p","message":{"role":"user","content":"fix the bug "+extra}},
            {"type":"assistant","sessionId":"s","uuid":"2","message":{"id":"m","model":"claude-x","role":"assistant","content":[{"type":"text","text":"done"}]}}]
    return "\n".join(json.dumps(r) for r in rows)

def client(name):
    A._hits.clear()  # every test signs up from the same address
    c = TestClient(A.app)
    r = c.post("/signup", data={"terms": "yes", "name": name, "pw": "password123"}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/contribute").text
    csrf = re.search(r'data-csrf="([0-9a-f]+)"', page).group(1)
    return c, csrf

def test_flow():
    a, ca = client("alice")
    b, cb = client("bob")
    r = a.post("/api/draft", json={"title": "fix a bug", "content": trace()})  # no csrf
    assert r.status_code == 403
    r = a.post("/api/draft", json={"title": "fix a bug", "content": trace("key sk-ant-api03-AbCdEf1234567890XyZabc")}, headers={"X-CSRF": ca})
    assert r.status_code == 422, r.text
    r = a.post("/api/draft", json={"title": "fix a bug", "content": trace(), "outcome": "failed", "notes": "went wrong at 2"}, headers={"X-CSRF": ca})
    assert r.status_code == 200, r.text
    iid = r.json()["id"]
    assert b.get(f"/item/{iid}").status_code == 404     # drafts are private
    assert "only you can see it" in a.get(f"/item/{iid}").text
    dl = a.get(f"/item/{iid}.jsonl"); assert dl.status_code == 200 and '"type": "session"' in dl.text and "/Users/jane" not in dl.text
    assert a.post(f"/item/{iid}/publish", data={"csrf": ca}, follow_redirects=False).status_code == 400
    assert a.post(f"/item/{iid}/publish", data={"csrf": ca, "ack": "yes"}, follow_redirects=False).status_code == 303
    assert "fix a bug" in b.get("/").text and "fix a bug" in b.get("/browse").text
    # the home page is the home page for everyone: someone logged in who has published still gets
    # the introduction and the steps there, and the list by itself is at /browse
    home = a.get("/").text
    assert "<h1>Contribute your agent logs to accelerate open-source LLM development.</h1>" in home
    assert "Contribute your own traces" in home
    assert "<h1>Contribute your agent logs" not in a.get("/browse").text
    # under the steps it lists the latest few, newest first, and says when the newest one came in
    assert re.search(r'<h2 id="latest">Latest contributions <span class="when">\((just now|1 minute ago)\)</span></h2>', home)
    latest = home.split('<h2 id="latest">')[1]
    assert latest.count('<a href="/item/') == 2 * min(A.HOME_LATEST, latest.count("<li>")) and "fix a bug" in latest
    assert latest.count("<li>") <= A.HOME_LATEST and "· yours</div>" in latest
    # the home page had pages of its own once: those go to the longer list
    assert a.get("/?p=2", follow_redirects=False).headers["location"] == "/browse"
    # on the trace's own page its owner sees "yours", and nobody else does
    assert " · yours" in a.get(f"/item/{iid}").text
    assert "only you see this" not in a.get(f"/item/{iid}").text and "yours" not in b.get(f"/item/{iid}").text
    # the page used to be called "new", and the tab for the data says "download"
    assert b.get("/new", follow_redirects=False).headers["location"] == "/browse"
    assert b.get("/download", follow_redirects=False).headers["location"] == "/download-data"
    assert b.get("/data", follow_redirects=False).headers["location"] == "/download-data"   # its address until now
    nav = b.get("/").text.split("<header>")[1].split("</header>")[0]
    assert [x.split("<")[0] for x in nav.split('">')[2:7]] == ["browse", "download data", "contribute", "progress", "faq"]
    assert b.post(f"/vote/i/{iid}", data={"csrf": cb}).status_code in (404, 405)  # no voting
    b.post(f"/item/{iid}/comment", data={"csrf": cb, "text": "step 2 skipped the tests", "step": "2", "verdict": "bad"})
    page = b.get(f"/item/{iid}").text
    assert "step 2 skipped the tests" in page and "points" not in page
    # everything is listed in an index, one line a trace, with where its file is
    d = [json.loads(l) for l in b.get("/data/index.jsonl").text.splitlines()]
    assert d[0]["feedback"][0]["verdict"] == "bad" and d[0]["license"] == "CC0-1.0" and d[0]["steps"] == 2
    assert d[0]["file"].endswith(f"/item/{iid}.jsonl") and "content" not in d[0]
    assert TestClient(A.app).get(d[0]["file"]).status_code == 200
    assert "/data/index.jsonl" in b.get("/download-data").text and "1 trace so far" in b.get("/download-data").text
    # the size is said in the unit that fits it, from bytes up
    assert re.search(r"1 trace so far, \d+ bytes of text\.", b.get("/download-data").text)
    assert [A.size_words(n) for n in (0, 1, 999, 1000, 34_567, 999_949, 999_960, 1_234_567, 5_100_000_000, 2_000_000_000_000, 3_210_000_000_000_000)] == [
        "0 bytes", "1 byte", "999 bytes", "1.0 KB", "34.6 KB", "999.9 KB", "1.0 MB", "1.2 MB", "5.1 GB", "2.0 TB", "3,210.0 TB"]
    assert b.get("/dump.jsonl", follow_redirects=False).headers["location"] == "/download-data"
    r = a.post("/api/draft", json={"title": "fix a bug", "content": trace()}, headers={"X-CSRF": ca})
    assert r.status_code == 409  # duplicate
    # traces are never linked to their submitter in public
    assert "fix a bug" not in b.get("/user/alice").text and "fix a bug" in a.get("/user/alice").text
    assert "alice" not in b.get(f"/item/{iid}").text and "alice" not in b.get("/").text
    assert "alice" not in b.get("/data/index.jsonl").text
    a.post(f"/item/{iid}/comment", data={"csrf": ca, "text": "my own note"})
    assert "contributor" in b.get(f"/item/{iid}").text and "alice" not in b.get(f"/item/{iid}").text
    assert "fix a bug" in b.get("/search?q=bug").text and "fix a bug" not in b.get("/search?q=zebra").text
    assert b.get("/leaders").status_code == 404
    # what someone has shared is for them alone, and there's no way to turn that off
    assert "1 trace" not in b.get("/user/alice").text and "1 trace" in a.get("/user/alice").text
    assert "1 note" in b.get("/user/bob").text and "1 note" not in a.get("/user/bob").text
    assert "fix a bug" in a.get("/user/alice").text and "fix a bug" not in b.get("/user/alice").text
    assert a.post("/user/privacy", data={"csrf": ca, "show_stats": "yes", "show_traces": "yes"}).status_code in (404, 405)
    assert "fix a bug" not in b.get("/user/alice").text and "alice" not in b.get(f"/item/{iid}").text
    assert "/user/alice" not in b.get("/").text and "show_traces" not in a.get("/user/alice").text
    # new accounts can't flag yet
    assert b.post(f"/item/{iid}/flag", data={"csrf": cb}).status_code == 403
    assert b.get("/faq").status_code == 200 and b.get("/rules.json").json()

def test_no_daily_cap_and_token():
    # an account made a minute ago publishes as many as it has: what it may send is bounded in bytes, not in traces
    c, cc = client("carol")
    ids = [c.post("/api/draft", json={"title": f"task {i}", "content": trace(str(i))}, headers={"X-CSRF": cc}).json()["id"] for i in range(5)]
    codes = [c.post(f"/item/{i}/publish", data={"csrf": cc, "ack": "yes", **({"anonymous": "yes"} if i == ids[-1] else {})},
                    follow_redirects=False).status_code for i in ids]
    assert codes == [303] * 5 and "daily_limit" not in c.get("/api/me").json()
    tok = re.search(r'<code class="code">(ct_[^<]+)</code>', c.post("/user/token", data={"csrf": cc}).text).group(1)
    assert tok not in c.get("/account").text  # shown once
    anon = TestClient(A.app)
    sts = ct.to_sts("pi", "m", [{"role":"user","content":"a"},{"role":"assistant","content":"b"}])
    r = anon.post("/api/draft", json={"title": "via cli", "content": sts}, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text

def test_public_bucket(monkeypatch):
    monkeypatch.setattr(A, "PUBLIC_URL", "https://files.example.org")
    d, cd = client("dana")
    iid = d.post("/api/draft", json={"title": "public bucket", "content": trace("bucket")}, headers={"X-CSRF": cd}).json()["id"]
    with A.db() as c:
        draft_key = c.execute("select blob_key from items where pid=?", (iid,)).fetchone()["blob_key"]
    assert draft_key.startswith("drafts/")
    assert 'data-src="/item/%s.jsonl"' % iid in d.get(f"/item/{iid}").text      # drafts come from the server
    assert d.get(f"/item/{iid}.jsonl").status_code == 200
    d.post(f"/item/{iid}/publish", data={"csrf": cd, "ack": "yes"})
    with A.db() as c:
        key = c.execute("select blob_key from items where pid=?", (iid,)).fetchone()["blob_key"]
    assert key.startswith("traces/") and A.storage.get_text(A.store, key).startswith('{"type": "session"')
    import pytest
    with pytest.raises(FileNotFoundError):
        A.store.get(draft_key)
    anon = TestClient(A.app)
    assert f'data-src="https://files.example.org/{key}"' in anon.get(f"/item/{iid}").text
    r = anon.get(f"/item/{iid}.jsonl", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == f"https://files.example.org/{key}"
    r = anon.get("/data/index.jsonl", follow_redirects=False)
    assert r.headers["location"] == "https://files.example.org/exports/index.jsonl.gz"
    import gzip
    assert A.write_export() >= 1
    line = [json.loads(l) for l in gzip.decompress(A.store.get("exports/index.jsonl.gz")).decode().splitlines()
            if "public bucket" in l][0]
    assert line["file"] == f"https://files.example.org/{key}"
    assert "https://files.example.org/exports/index.jsonl.gz | gunzip" in anon.get("/download-data").text
    # an admin hiding it moves the file off its public address
    with A.db() as c:
        c.execute("update users set is_admin=1 where name='dana'")
    d.post(f"/item/{iid}/flag", data={"csrf": cd})
    with A.db() as c:
        hidden = c.execute("select blob_key, dead from items where pid=?", (iid,)).fetchone()
    assert hidden["dead"] and hidden["blob_key"].startswith("hidden/")
    with pytest.raises(FileNotFoundError):
        A.store.get(key)
    assert 'data-src="/item/%s.jsonl"' % iid in d.get(f"/item/{iid}").text


def test_a_trace_has_a_random_id():
    a, ca = client("idris")
    h = {"X-CSRF": ca}
    d = a.post("/api/draft", json={"title": "random id", "content": trace("random id")}, headers=h).json()
    iid = d["id"]
    assert re.fullmatch(r"[a-hjkmnp-z][a-hjkmnp-z2-9]{9}", iid) and d["review_url"] == f"/item/{iid}"
    with A.db() as c:
        n = c.execute("select id from items where pid=?", (iid,)).fetchone()["id"]
    # the file you download is named after it
    assert a.get(f"/item/{iid}.jsonl").headers["content-disposition"] == f'attachment; filename="{iid}.jsonl"'
    # a link from before ids were random carries the row's number, and leads to the same page
    r = a.get(f"/item/{n}", follow_redirects=False)
    assert r.status_code == 301 and r.headers["location"] == f"/item/{iid}"
    assert a.get(f"/item/{n}.jsonl").headers["content-disposition"] == f'attachment; filename="{iid}.jsonl"'
    b, _ = client("ivor")
    assert b.get(f"/item/{n}", follow_redirects=False).status_code == 404 and b.get(f"/item/{iid}").status_code == 404  # a draft is private either way
    assert a.get("/item/nosuchid22").status_code == 404 and a.get("/item/" + "9" * 20).status_code == 404
    # a cli from before 0.4.4 only takes numbers, so the API still answers it with the number, and takes it back
    old = {**h, "User-Agent": "commontraces/0.4.3"}
    assert n in [x["id"] for x in a.get("/api/me", headers=old).json()["drafts"]]
    assert iid in [x["id"] for x in a.get("/api/me", headers=h).json()["drafts"]]
    d2 = a.post("/api/draft", json={"title": "from an old cli", "content": trace("old cli")}, headers=old).json()
    assert isinstance(d2["id"], int) and re.fullmatch(r"/item/[a-z2-9]{10}", d2["review_url"])
    r = a.post(f"/api/item/{d2['id']}/publish", json={"confirm": "public"}, headers=old)
    assert r.status_code == 200 and r.json() == {"id": d2["id"], "url": d2["review_url"], "anonymous": False}
    r = a.post(f"/api/item/{iid}/publish", json={"confirm": "public"}, headers={**h, "User-Agent": "commontraces/0.4.4"})
    assert r.json() == {"id": iid, "url": f"/item/{iid}", "anonymous": False}
    # the list of everything published names it by that id, and so do the sitemap and the pages
    line = [json.loads(l) for l in a.get("/data/index.jsonl").text.splitlines() if '"random id"' in l][0]
    assert line["id"] == iid and line["url"].endswith(f"/item/{iid}") and line["file"].endswith(f"/item/{iid}.jsonl")
    assert f"/item/{iid}</loc>" in a.get("/sitemap.xml").text and f'href="/item/{iid}"' in a.get("/browse").text
    page = a.get(f"/item/{iid}").text
    assert f'action="/item/{iid}/comment"' in page and f'href="/item/{iid}.jsonl"' in page and f"/item/{n}" not in page
    r = a.post(f"/item/{iid}/comment", data={"csrf": ca, "text": "reads well"}, follow_redirects=False)
    assert r.headers["location"] == f"/item/{iid}#comments"
    assert a.post(f"/api/item/{n}/delete", json={}, headers=old).json() == {"id": n, "deleted": True, "was": "published"}
    assert a.get(f"/item/{iid}").status_code == 404


def test_a_database_from_before_random_ids_gets_them(tmp_path):
    import sqlite3, db as dblib
    path = str(tmp_path / "old.db")
    d = dblib.DB(path)
    d.init()
    with d() as c:
        c.execute("drop index items_pid")
        for i in range(3):
            c.execute("insert into items(kind, title, blob_key, created) values('trace', ?, ?, 1)", (f"old {i}", f"k{i}"))
        assert [r["pid"] for r in c.execute("select pid from items").fetchall()] == [None] * 3
    d2 = dblib.DB(path)
    d2.init()
    with d2() as c:
        ids = [r["pid"] for r in c.execute("select pid from items order by id").fetchall()]
        assert len(set(ids)) == 3 and all(re.fullmatch(r"[a-hjkmnp-z][a-hjkmnp-z2-9]{9}", x) for x in ids)
        import pytest
        with pytest.raises(sqlite3.IntegrityError):   # and no two traces can share one
            c.execute("update items set pid=? where pid=?", (ids[0], ids[1]))


def test_contribute_page_has_the_steps_then_the_upload_form():
    anon = TestClient(A.app)
    r = anon.get("/contribute", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/contribute"   # it needs an account
    r = anon.get("/submit", follow_redirects=False)                                      # its address until now
    assert r.status_code == 301 and r.headers["location"] == "/contribute"
    a, _ = client("carla")
    page = a.get("/contribute").text
    assert "<title>contribute | commontraces</title>" in page
    # the same box as the home page, first, and no ticks on the steps for someone signed in
    home = a.get("/").text
    box = page.split('<section class="contribute" id="contribute">')[1].split("</section>")[0]
    assert box == home.split('<section class="contribute" id="contribute">')[1].split("</section>")[0]
    # someone signed in has an account, so that step is only there for a visitor
    assert "Make an account" not in box and "<li class=" not in box and box.count("<li>") == 2
    assert '<li><span class="t"><a href="/login#signup">Make an account</a>. No email needed.</span></li>' in anon.get("/").text
    # the account page has no "about" box to fill in
    mine = a.get("/account").text
    assert "<td>user</td>" in mine and "about</td>" not in mine and 'name="about"' not in mine
    assert a.post("/user/about", data={"about": "hello"}).status_code in (404, 405)
    assert "Install the cli and log in" in box and "wait for my answer before you clean or upload anything." in html.unescape(box)
    # and under it, the form for uploading from the browser
    rest = page.split("</section>")[1]
    assert ("<p>You can also upload online. Pick a session file or paste one in. We clean it on your computer first. "
            "Nothing is sent until you save a draft, and the draft stays private until you publish it.</p>") in rest
    assert 'id="file"' in rest and 'id="paste"' in rest and "/static/submit.js" in rest
    option = re.search(r'<input type="checkbox" id="email-hints"[^>]*>', rest).group()
    assert "checked" not in option
    assert json.loads(re.search(r"data-model='([^']+)'", option).group(1)) == ct.EMAIL_CONTEXT
    assert a.get(re.search(r'data-src="([^"]+)"', option).group(1)).status_code == 200
    assert "Disallow: /contribute\n" in anon.get("/robots.txt").text
    # the page runs the cli's own privacy model, at the version the cli names, and says how big it is
    m = ct.KNOWN_MODELS[ct.DEFAULT_MODEL]
    assert f'data-model="{ct.DEFAULT_MODEL}" data-model-revision="{m["revision"]}" data-model-file="model.small"' in rest
    assert "with a model that runs in your browser (a 100 MB download the first time, slow on long traces)" in rest
    js = a.get("/static/submit.js").text
    assert "root.dataset.modelRevision" in js and "privacy-filter" not in js and "875" not in page


def test_gitleaks_reads_an_upload_after_the_rules(tmp_path, monkeypatch):
    """Where gitleaks is installed, an upload it still finds a secret in is refused. The
    cli is told the rows and the rule. The upload page asks for the values too, so it
    can take them out of the text it holds, and gets them back in the answer only."""
    fake = "zq-plum-7781-fennel"  # no rule knows this shape: only the stand-in calls it a secret
    exe = tmp_path / "gitleaks"
    exe.write_text("#!" + sys.executable + r"""
import json, re, sys
out = []
for n, line in enumerate(sys.stdin.buffer.read().decode("utf-8").split("\n"), 1):
    for m in re.finditer(r"zq-[a-z]+-\d{4}-[a-z]+", line):
        out.append({"RuleID": "stand-in", "Secret": m.group(0), "StartLine": n, "StartColumn": m.start() + 1, "EndColumn": m.end()})
json.dump(out, sys.stdout)
""")
    exe.chmod(0o755)
    a, ca = client("gina")
    body = {"title": "fix a bug", "content": trace("the box wants " + fake)}
    assert a.post("/api/draft", json=body, headers={"X-CSRF": ca}).status_code == 200  # without gitleaks, the rules alone decide
    monkeypatch.setenv("COMMONTRACES_GITLEAKS", str(exe))
    body["title"] = "fix another bug"
    r = a.post("/api/draft", json=body, headers={"X-CSRF": ca})
    assert r.status_code == 422, r.text
    assert r.json() == {"error": "gitleaks still finds what look like secrets (stand-in) on lines [1]. The cli takes these out "
                                 "from 0.4.5 on: run `commontraces update`, then clean the session again."}
    r = a.post("/api/draft", json=dict(body, show_secrets=True), headers={"X-CSRF": ca})
    assert r.status_code == 422 and r.json()["secrets"] == [{"line": 1, "rule": "stand-in", "value": fake, "replace": True}]
    r = a.post("/api/draft", json=dict(body, content=trace("the box wants [SECRET_1]"), show_secrets=True), headers={"X-CSRF": ca})
    assert r.status_code == 200, r.text  # with the value gone, it's a draft
    assert fake not in a.get(f"/item/{r.json()['id']}.jsonl").text


def test_signing_up_means_agreeing_to_the_terms():
    """The form has a box to tick, the site refuses a sign-up without it, and the account
    keeps which version of the terms its owner agreed to, and when."""
    A._hits.clear()
    c = TestClient(A.app)
    form = c.get("/login").text.split('id="signup"')[1]
    assert ('<label><input type="checkbox" name="terms" value="yes" required> I agree to the '
            '<a href="/terms" target="_blank" rel="noopener">terms</a>.</label>') in form
    r = c.post("/signup", data={"name": "noterms", "pw": "password123"}, follow_redirects=False)
    assert r.status_code == 303 and "tick+the+box+to+agree+to+the+terms" in r.headers["location"]
    assert c.get("/user/noterms").status_code == 404  # no account was made, and no try was used up
    for _ in range(6):
        c.post("/signup", data={"name": "noterms", "pw": "password123"}, follow_redirects=False)
    before = __import__("time").time()
    r = c.post("/signup", data={"terms": "yes", "name": "agreed", "pw": "password123"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/account"
    with A.db() as db:
        row = db.execute("select terms_version, terms_at from users where name=?", ("agreed",)).fetchone()
    assert row["terms_version"] == A.TERMS_VERSION == "1" and before <= row["terms_at"] <= __import__("time").time()
    # the terms are a page of their own, linked from every page's footer
    page = c.get("/terms")
    assert page.status_code == 200 and "<title>terms | commontraces</title>" in page.text
    text = html.unescape(page.text)
    assert "1. Agreeing to these terms" in text and "you dedicate your rights in it to the public domain under" in text
    assert "our total liability is limited to $100." in text and "Version 1, effective December 20, 2026." in text
    # the terms say what the site does: an email is optional, and an anonymous trace can't be deleted by its author
    assert "we don't ask for your email" not in text and "An email address is optional." in text
    assert "You can delete your traces at any time, except ones you published anonymously." in text
    assert "You must be 18 or older" in text and "the laws of California, and disputes go to the courts of San Francisco County." in text
    body = text.split("<main>")[1].split("</main>")[0]
    assert "[" not in body and "(draft)" not in body and "for counsel" not in body   # nothing left to fill in
    assert 'email <a href="mailto:team@commontraces.org">team@commontraces.org</a>, including for copyright claims' in text
    assert "Induction Labs" not in text and "512(c)" not in text
    assert '<a href="/terms">terms</a>' in c.get("/").text.split("<footer>")[1]
    assert "/terms</loc>" in c.get("/sitemap.xml").text


def test_turnstile(monkeypatch):
    import io
    monkeypatch.setattr(A, "TURNSTILE_SECRET", "secret")
    monkeypatch.setattr(A, "TURNSTILE_SITEKEY", "site")
    answers = []
    def fake(url, data, timeout):
        answers.append(data)
        return io.BytesIO(json.dumps({"success": b"good" in data}).encode())
    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    A._hits.clear()  # the signup rate limit is per IP, and every test shares one
    c = TestClient(A.app)
    assert 'data-sitekey="site"' in c.get("/login").text
    r = c.post("/signup", data={"terms": "yes", "name": "bot1", "pw": "password123", "cf-turnstile-response": "bad"}, follow_redirects=False)
    assert "bot+check" in r.headers["location"]
    r = c.post("/signup", data={"terms": "yes", "name": "person1", "pw": "password123", "cf-turnstile-response": "good"}, follow_redirects=False)
    assert r.headers["location"] == "/account"


def test_direct_upload(monkeypatch):
    import pytest, boto3, storage
    moto = pytest.importorskip("moto")
    os.environ.update(AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x", AWS_DEFAULT_REGION="us-east-1")
    with moto.mock_aws():
        boto3.client("s3").create_bucket(Bucket="cp-up")
        s3 = storage.S3Store("cp-up")
        monkeypatch.setattr(A, "store", s3)
        e, ce = client("erin")
        h = {"X-CSRF": ce}
        body = trace("direct upload")
        up = e.post("/api/upload", json={"bytes": len(body.encode())}, headers=h).json()
        assert up["key"].startswith("incoming/") and "Signature" in up["url"] and "incoming" in up["url"]
        assert e.post("/api/upload", json={"bytes": 50_000_000}, headers=h).status_code == 413
        s3.put(up["key"], body.encode())  # stands in for the browser's PUT to the bucket
        f, cf = client("frank")
        assert f.post("/api/draft", json={"title": "not mine", "key": up["key"]}, headers={"X-CSRF": cf}).status_code == 400
        r = e.post("/api/draft", json={"title": "direct upload", "key": up["key"]}, headers=h)
        assert r.status_code == 200, r.text
        keys = [o["Key"] for o in boto3.client("s3").list_objects_v2(Bucket="cp-up").get("Contents", [])]
        assert not any(k.startswith("incoming/") for k in keys) and any(k.startswith("drafts/") for k in keys)
        assert e.post("/api/draft", json={"title": "again", "key": up["key"]}, headers=h).status_code == 400


def test_upload_needs_bucket():
    g, cg = client("gwen")
    assert g.post("/api/upload", json={"bytes": 10}, headers={"X-CSRF": cg}).status_code == 404


def test_proxy_settings(monkeypatch):
    c = TestClient(A.app)
    monkeypatch.setattr(A, "ORIGIN_SECRET", "s3cret")
    assert c.get("/faq").status_code == 404
    assert c.get("/faq", headers={"X-Origin-Auth": "s3cret"}).status_code == 200
    # the host's own check that a new copy is up doesn't come through the proxy, and learns nothing else
    r = c.get("/healthz", headers={"Host": "healthcheck.railway.app"})
    assert (r.status_code, r.text) == (200, "ok") and c.get("/healthz/x").status_code == 404
    monkeypatch.setattr(A, "ORIGIN_SECRET", "")
    from starlette.requests import Request
    req = lambda h: Request({"type": "http", "headers": [(k.lower().encode(), v.encode()) for k, v in h.items()], "client": ("10.0.0.1", 1)})
    assert A.client_ip(req({"X-Forwarded-For": "203.0.113.9"})) == "10.0.0.1"  # never trusted
    monkeypatch.setattr(A, "CLIENT_IP_HEADER", "CF-Connecting-IP")
    assert A.client_ip(req({"CF-Connecting-IP": "198.51.100.7"})) == "198.51.100.7"


def test_device_login_and_api_publish():
    A._hits.clear()
    e, ce = client("devuser")
    anon = TestClient(A.app)
    d = anon.post("/api/device", json={"label": "commontraces cli on box<script>"}).json()
    assert re.fullmatch(r"[A-Z]{4}-[A-Z]{4}", d["user_code"])
    assert anon.post("/api/device/token", json={"device_code": d["device_code"]}).status_code == 428
    # the page asks you to log in first, and comes back to the code
    r = anon.get(d["verification_path_complete"], follow_redirects=False)
    assert r.status_code == 303 and "next=%2Fdevice%3Fcode%3D" in r.headers["location"]
    page = e.get("/device?code=" + d["user_code"].lower().replace("-", "")).text
    assert d["user_code"] in page and "<script>" not in page and "commontraces cli on boxscript" in page
    assert e.post("/device", data={"code": d["user_code"], "action": "approve"}).status_code == 403  # csrf
    assert "Done" in e.post("/device", data={"code": d["user_code"], "action": "approve", "csrf": ce}).text
    got = anon.post("/api/device/token", json={"device_code": d["device_code"]}).json()
    assert got["name"] == "devuser" and got["token"].startswith("ct_")
    assert anon.post("/api/device/token", json={"device_code": d["device_code"]}).status_code == 410  # once only
    h = {"Authorization": f"Bearer {got['token']}"}
    assert anon.get("/api/me", headers=h).json()["name"] == "devuser"
    iid = anon.post("/api/draft", json={"title": "from device", "content": trace("dev")}, headers=h).json()["id"]
    assert anon.post(f"/api/item/{iid}/publish", json={}, headers=h).status_code == 400
    assert anon.post(f"/api/item/{iid}/publish", json={"confirm": "public"}, headers=h).status_code == 200
    assert "from device" in anon.get("/").text
    # a token uploads and publishes; it can't run the rest of the account
    d3 = anon.post("/api/device", json={}).json()
    assert anon.post("/device", data={"code": d3["user_code"], "action": "approve"}, headers=h).status_code == 403
    assert anon.post("/user/token", headers=h, follow_redirects=False).status_code == 403
    assert anon.post(f"/item/{iid}/delete", headers=h, follow_redirects=False).status_code == 403
    assert anon.get(f"/item/{iid}").status_code == 200
    # a denied code can't be used
    d2 = anon.post("/api/device", json={}).json()
    e.post("/device", data={"code": d2["user_code"], "action": "deny", "csrf": ce})
    assert anon.post("/api/device/token", json={"device_code": d2["device_code"]}).status_code == 403
    # removing the device stops its token
    tid = re.search(r'/user/token/(\d+)/revoke', e.get("/account").text).group(1)
    e.post(f"/user/token/{tid}/revoke", data={"csrf": ce})
    assert anon.get("/api/me", headers=h).status_code == 401


def test_install_files():
    c = TestClient(A.app)
    sh = c.get("/install.sh")
    assert sh.status_code == 200 and "__SITE__" not in sh.text and A.WHEEL_NAME in sh.text
    assert "__WHEEL__" not in c.get("/install.ps1").text
    # both installers end on how to share a session, and send nobody to a `setup` command
    for path in ("/install.sh", "/install.ps1"):
        text = c.get(path).text
        assert "Share a session:" in text and "setup" not in text.replace("astral-sh/setup-uv", "")
        # and both put the privacy model in by default, with a way to skip it
        assert "model install" in text and "COMMONTRACES_NO_MODEL" in text and "Installing the privacy model" in text
        assert "To skip the download, rerun with -" in text and "model skip" in text
        assert "gitleaks install" in text  # and the secret scanner, so the first clean doesn't wait for it
    skill = c.get("/skill.md").text
    assert "name: commontraces" in skill
    # the agent publishes what the user agreed to, with the command the cli gives for it, and nothing is rated
    assert "4. **Check and publish.**" in skill and "commontraces upload <path of the cleaned file> --publish --yes --json" in skill
    assert "The user's yes in step 2 is what lets you publish" in skill
    for gone in ("--clear", "privacy check", "the check saw", "`held`", "`seen`"):
        assert gone not in skill, gone
    for gone in ("rated", "--privacy", " low,", "medium", "no pattern for"):
        assert gone not in skill, gone
    faq = c.get("/faq").text
    assert "then scans the result with its own default rules. The cli replaces what it flags, and stops the upload if it can't replace a match safely." in faq
    assert "If its folder is excluded, leave it out. Pass `--force` only if the user says to share that one anyway." in skill
    for gone in ("rates each session", "--privacy", "safest rating", "no pattern for", "privacy check", "it saw something"):
        assert gone not in faq, gone
    import io, zipfile
    w = c.get("/dl/" + A.WHEEL_NAME)
    z = zipfile.ZipFile(io.BytesIO(w.content))
    names = z.namelist()
    assert "commontraces.py" in names and any(n.endswith("entry_points.txt") for n in names)
    # the wheel made here and the one on PyPI describe the cli in the same words
    said = re.search(r'^description = "(.*)"$', (A.ROOT.parent / "cli" / "pyproject.toml").read_text(), re.M).group(1)
    assert f"Summary: {said}\n" in z.read(next(n for n in names if n.endswith("METADATA"))).decode()
    assert "Contribute your own traces" in c.get("/").text
    # what a cli asks once a day to keep itself current: the version served here, and the hash of that file
    import hashlib
    told = c.get("/api/cli").json()
    assert told == {"version": ct.__version__, "sha256": hashlib.sha256(c.get("/commontraces.py").content).hexdigest()}


def old(name, days=2):
    with A.db() as c:
        c.execute("update users set created=? where name=?", (A.time.time() - days * 86400, name))


def test_login_keeps_where_you_were_going():
    A._hits.clear()
    c, _ = client("Nextuser")
    anon = TestClient(A.app)
    nxt = "/device?code=ABCD-EFGH"
    r = anon.post("/login", data={"name": "nextuser", "pw": "wrong-password", "next": nxt}, follow_redirects=False)
    assert "next=%2Fdevice%3Fcode%3DABCD-EFGH" in r.headers["location"] and "err=" in r.headers["location"]
    assert 'name="next" value="/device?code=ABCD-EFGH"' in anon.get(r.headers["location"]).text
    r = anon.post("/signup", data={"terms": "yes", "name": "nextuser", "pw": "password123", "next": nxt}, follow_redirects=False)
    assert "taken" in r.headers["location"] and "next=%2Fdevice" in r.headers["location"]
    # names log in whatever their case, and next never leaves the site
    r = anon.post("/login", data={"name": "nextUSER", "pw": "password123", "next": nxt}, follow_redirects=False)
    assert r.headers["location"] == nxt
    for bad in ("//evil.example", "https://evil.example", "/\\evil.example"):
        r = anon.post("/login", data={"name": "nextuser", "pw": "password123", "next": bad}, follow_redirects=False)
        assert r.headers["location"] == "/"


def test_same_trace_new_title_is_a_duplicate():
    a, ca = client("dupa")
    b, cb = client("dupb")
    r = a.post("/api/draft", json={"title": "first title", "content": trace("dup")}, headers={"X-CSRF": ca})
    iid = r.json()["id"]
    r = a.post("/api/draft", json={"title": "another title", "content": trace("dup")}, headers={"X-CSRF": ca})
    assert r.status_code == 409 and f"/item/{iid}" in r.json()["error"]       # yours: here it is
    r = b.post("/api/draft", json={"title": "third title", "content": trace("dup")}, headers={"X-CSRF": cb})
    assert r.status_code == 409 and "/item/" not in r.json()["error"]         # someone else's: no link
    for body in ([1, 2], "text", {"title": "no content"}, {"title": "empty one", "content": "  "}):
        assert a.post("/api/draft", json=body, headers={"X-CSRF": ca}).status_code == 400


def test_flags_hide_and_an_admin_restores():
    A._hits.clear()
    with A.db() as c:
        c.execute("update users set is_admin=0")
    o, co = client("owner1")
    iid = o.post("/api/draft", json={"title": "to be flagged", "content": trace("flagme")}, headers={"X-CSRF": co}).json()["id"]
    f1, c1 = client("flag1"); old("flag1"); old("owner1")
    assert f1.post(f"/item/{iid}/flag", data={"csrf": c1}).status_code == 404          # a draft can't be flagged
    assert f1.post("/item/99999/flag", data={"csrf": c1}).status_code == 404
    o.post(f"/item/{iid}/publish", data={"csrf": co, "ack": "yes"})
    assert o.post(f"/item/{iid}/flag", data={"csrf": co}).status_code == 404           # nor your own
    f1.post(f"/item/{iid}/comment", data={"csrf": c1, "text": "spam spam spam"})
    cid = int(re.search(r"/comment/(\d+)/delete", f1.get(f"/item/{iid}").text).group(1))
    assert o.post(f"/comment/{cid}/delete", data={"csrf": co}).status_code == 404      # only its author or an admin
    assert "/comment/" not in o.get(f"/item/{iid}").text
    flaggers = [(f1, c1)]
    for n in ("flag2", "flag3"):
        A._hits.clear()
        flaggers.append(client(n)); old(n)
    for f, cf in flaggers:
        f.post(f"/item/{iid}/flag", data={"csrf": cf})
        f.post(f"/item/{iid}/flag", data={"csrf": cf})      # twice counts once
    anon = TestClient(A.app)
    assert anon.get(f"/item/{iid}").status_code == 404 and "to be flagged" not in anon.get("/").text
    assert "This trace is hidden" in o.get(f"/item/{iid}").text and "Put it back" not in o.get(f"/item/{iid}").text
    assert A._export_due.is_set()
    A._hits.clear()
    adm, cadm = client("boss")
    with A.db() as c:
        c.execute("update users set is_admin=1 where name='boss'")
    assert "to be flagged" in adm.get("/account").text and "Flagged and hidden" in adm.get("/account").text
    assert "Flagged and hidden" not in o.get("/account").text
    assert o.post(f"/item/{iid}/restore", data={"csrf": co}).status_code == 404
    assert adm.post(f"/item/{iid}/restore", data={"csrf": cadm}, follow_redirects=False).status_code == 303
    assert anon.get(f"/item/{iid}").status_code == 200 and anon.get(f"/item/{iid}.jsonl").status_code == 200
    for f, cf in flaggers:                                   # the same three can't hide it again
        f.post(f"/item/{iid}/flag", data={"csrf": cf})
    assert anon.get(f"/item/{iid}").status_code == 200
    assert adm.post(f"/comment/{cid}/delete", data={"csrf": cadm}, follow_redirects=False).status_code == 303
    assert "spam spam spam" not in anon.get(f"/item/{iid}").text
    # admins aren't held to the new-account publishing limit
    ids = [adm.post("/api/draft", json={"title": f"seed {i}", "content": trace(f"seed{i}")}, headers={"X-CSRF": cadm}).json()["id"] for i in range(5)]
    assert [adm.post(f"/item/{i}/publish", data={"csrf": cadm, "ack": "yes"}, follow_redirects=False).status_code for i in ids] == [303] * 5


def test_head_and_headers():
    c = TestClient(A.app)
    r = c.head("/faq")
    assert r.status_code == 200 and r.content == b"" and r.headers["x-frame-options"] == "DENY"
    assert c.head("/install.sh").status_code == 200 and c.head("/static/style.css").status_code == 200
    assert c.head("/nope").status_code == 404
    assert c.get("/faq").headers["x-content-type-options"] == "nosniff"


def test_export_file():
    import gzip
    a, ca = client("exporter")
    iid = a.post("/api/draft", json={"title": "goes in the export", "content": trace("export")}, headers={"X-CSRF": ca}).json()["id"]
    a.post(f"/item/{iid}/publish", data={"csrf": ca, "ack": "yes"})
    n = A.write_export()
    rows = [json.loads(l) for l in gzip.decompress(A.store.get(A.INDEX_KEY)).decode().splitlines()]
    assert n == len(rows) and any(r["title"] == "goes in the export" and r["license"] == "CC0-1.0" for r in rows)
    A._export_due.clear()
    a.post(f"/item/{iid}/delete", data={"csrf": ca})
    assert A._export_due.is_set()                          # deleting a published trace asks for a fresh index
    A.write_export()
    assert "goes in the export" not in gzip.decompress(A.store.get(A.INDEX_KEY)).decode()


def test_drafts_come_straight_from_the_bucket(monkeypatch):
    import pytest, boto3, storage
    moto = pytest.importorskip("moto")
    os.environ.update(AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x", AWS_DEFAULT_REGION="us-east-1")
    with moto.mock_aws():
        boto3.client("s3").create_bucket(Bucket="cp-drafts")
        monkeypatch.setattr(A, "store", storage.S3Store("cp-drafts"))
        monkeypatch.setattr(A, "PUBLIC_URL", "https://files.example.org")
        d, cd = client("drafty")
        iid = d.post("/api/draft", json={"title": "a private draft", "content": trace("presign")}, headers={"X-CSRF": cd}).json()["id"]
        src = re.search(r'data-src="([^"]+)"', d.get(f"/item/{iid}").text).group(1).replace("&amp;", "&")
        assert "/drafts/" in src and "X-Amz-Signature=" in src and "X-Amz-Expires=600" in src
        r = d.get(f"/item/{iid}.jsonl", follow_redirects=False)
        assert r.status_code == 302 and "response-content-disposition=attachment" in r.headers["location"]
        assert f"filename%3D%22{iid}.jsonl%22" in r.headers["location"]            # the file is named after the trace's id
        assert TestClient(A.app).get(f"/item/{iid}.jsonl", follow_redirects=False).status_code == 404   # still private
        d.post(f"/item/{iid}/publish", data={"csrf": cd, "ack": "yes"})
        assert 'data-src="https://files.example.org/traces/' in d.get(f"/item/{iid}").text
        # once it's public, anyone's download is named after its id too, where the public address would name it after its hash
        r = TestClient(A.app).get(f"/item/{iid}.jsonl", follow_redirects=False)
        assert r.status_code == 302 and "/traces/" in r.headers["location"] and f"filename%3D%22{iid}.jsonl%22" in r.headers["location"]
        assert A.write_export() >= 1 and boto3.client("s3").head_object(Bucket="cp-drafts", Key=A.INDEX_KEY)["ContentLength"] > 0
        # an upload that never became a draft is swept once it's a day old, and nothing else is
        A.store.put("incoming/7/abandoned.jsonl", b"{}")
        assert A.store.sweep("incoming/", 86400) == 0 and A.store.size("incoming/7/abandoned.jsonl") == 2
        keys = lambda: {o["Key"] for o in boto3.client("s3").list_objects_v2(Bucket="cp-drafts").get("Contents", [])}
        before = keys()
        assert A.store.sweep("incoming/", -60) == 1 and before - keys() == {"incoming/7/abandoned.jsonl"}


def test_change_password():
    A._hits.clear()
    a, ca = client("pwuser")
    other = TestClient(A.app)                                   # the same person in a second browser
    other.post("/login", data={"name": "pwuser", "pw": "password123"})
    assert "pwuser" in other.get("/account").text
    assert a.post("/user/password", data={"old": "password123", "new": "new-password-1"}).status_code == 403   # no csrf
    assert a.post("/user/password", data={"csrf": ca, "old": "wrong-one", "new": "new-password-1"}).status_code == 400
    assert a.post("/user/password", data={"csrf": ca, "old": "password123", "new": "short"}).status_code == 400
    r = a.post("/user/password", data={"csrf": ca, "old": "password123", "new": "new-password-1"}, follow_redirects=False)
    assert r.status_code == 303 and "Password changed" in a.get(r.headers["location"]).text
    assert other.get("/account", follow_redirects=False).status_code == 303      # the other browser is logged out
    fresh = TestClient(A.app)
    assert "wrong" in fresh.post("/login", data={"name": "pwuser", "pw": "password123"}, follow_redirects=False).headers["location"]
    assert fresh.post("/login", data={"name": "pwuser", "pw": "new-password-1"}, follow_redirects=False).headers["location"] == "/"


def test_a_session_is_kept_as_a_hash_and_older_ones_still_log_in():
    import hashlib
    A._hits.clear()
    a, ca = client("hashed")
    cookie = a.cookies.get("s")
    def rows():
        with A.db() as c:
            return [r["token"] for r in c.execute("select s.token from sessions s join users u on u.id=s.user_id "
                                                  "where u.name='hashed' order by s.created").fetchall()]
    kept = hashlib.sha256(cookie.encode()).hexdigest()
    assert rows() == [kept] and "hashed" in a.get("/account").text       # the table has the hash, the browser the cookie
    thief = TestClient(A.app)
    thief.cookies.set("s", kept)                                          # what the table holds is no use as a cookie
    assert thief.get("/account", follow_redirects=False).status_code == 303
    # a row from before sessions were hashed holds the cookie itself, and that browser stays logged in
    with A.db() as c:
        uid = c.execute("select id from users where name='hashed'").fetchone()["id"]
        c.execute("insert into sessions values(?,?,?)", ("cookie-from-before-hashing", uid, 1.0))
    old = TestClient(A.app)
    old.cookies.set("s", "cookie-from-before-hashing")
    assert "hashed" in old.get("/account").text
    co = re.search(r'data-csrf="([0-9a-f]+)"', old.get("/contribute").text).group(1)
    # changing the password from it keeps it and logs the other browser out
    r = old.post("/user/password", data={"csrf": co, "old": "password123", "new": "new-password-1"}, follow_redirects=False)
    assert r.status_code == 303 and rows() == ["cookie-from-before-hashing"]
    assert "hashed" in old.get("/account").text and a.get("/account", follow_redirects=False).status_code == 303
    # and logging out takes its row away
    old.get("/logout", follow_redirects=False)
    assert rows() == []


def test_logins_from_before_are_hashed_when_the_site_starts():
    import hashlib
    A._hits.clear()
    a, ca = client("carried")
    now = hashlib.sha256(a.cookies.get("s").encode()).hexdigest()
    with A.db() as c:
        uid = c.execute("select id from users where name='carried'").fetchone()["id"]
        c.execute("insert into sessions values(?,?,?)", ("cookie-from-before-hashing-2", uid, 1.0))   # as an older site saved it
    old = TestClient(A.app)
    old.cookies.set("s", "cookie-from-before-hashing-2")
    assert "carried" in old.get("/account").text
    def rows():
        with A.db() as c:
            return [r["token"] for r in c.execute("select token from sessions where user_id=? order by created", (uid,)).fetchall()]
    for _ in range(2):                                       # every start does this; the second finds nothing to do
        A.db.init()
        assert rows() == [hashlib.sha256(b"cookie-from-before-hashing-2").hexdigest(), now]
        assert "carried" in old.get("/account").text and "carried" in a.get("/account").text   # both browsers are still logged in
    with A.db() as c:
        assert c.execute("select count(*) n from sessions where length(token)<>64").fetchone()["n"] == 0


def test_static_files_are_versioned():
    a, _ = client("staticv")
    page = a.get("/contribute").text
    v = re.search(r'/static/submit\.js\?v=([0-9a-f]{10})"', page).group(1)
    assert v == A.STATIC_V and f"/static/style.css?v={v}" in page
    assert a.get(f"/static/submit.js?v={v}").status_code == 200
    assert f"style.css?v={v}" in a.get("/item/999999").text          # the error page too


def test_a_draft_page_has_no_rating_and_no_list_of_things_the_site_saw():
    a, ca = client("rated")
    post = lambda extra, **kw: a.post("/api/draft", json={"title": "a draft to look at", "content": trace(extra), **kw}, headers={"X-CSRF": ca}).json()["id"]
    # a cli from before 0.4.6 still sends its rating: the site takes the draft and keeps none of it
    plain, old, junk = post("r1"), post("r2", privacy="high"), post("r3", privacy={"level": "<b>"})
    for iid in (plain, old, junk):
        page = a.get(f"/item/{iid}").text
        assert "Privacy check" not in page and "Before you publish, look for" not in page and ">high<" not in page
    with A.db() as c:
        assert [r["cli_privacy"] for r in c.execute("select cli_privacy from items where pid in (?,?,?)", (plain, old, junk))] == [None] * 3
    # nothing reads a draft for what it is about: one that says it's confidential gets the same page as any other
    said = post("this one is strictly confidential, r4")
    page = html.unescape(a.get(f"/item/{said}").text)
    assert "Before you publish" not in page and "text marked confidential" not in page and "strictly confidential, r4" in page
    assert a.post(f"/item/{said}/publish", data={"csrf": ca, "ack": "yes"}, follow_redirects=False).status_code == 303


def test_publish_anonymously():
    a, ca = client("anna")
    b, cb = client("ben")
    h = {"X-CSRF": ca}
    # marked when it's uploaded: the draft still belongs to anna, or she couldn't read it
    iid = a.post("/api/draft", json={"title": "anonymous one", "content": trace("anon 1"), "anonymous": True}, headers=h).json()["id"]
    page = a.get(f"/item/{iid}").text
    assert 'name="anonymous" value="yes" checked' in page and b.get(f"/item/{iid}").status_code == 404
    me = a.get("/api/me").json()
    assert me["drafts"][0]["anonymous"] is True
    assert a.post(f"/item/{iid}/publish", data={"csrf": ca, "ack": "yes", "anonymous": "yes"}, follow_redirects=False).status_code == 303
    with A.db() as c:
        row = c.execute("select user_id, anonymous, published, created from items where pid=?", (iid,)).fetchone()
    assert row["user_id"] is None and row["anonymous"] == 1
    assert row["published"] % 3600 == 0 and row["created"] == row["published"]     # no exact time to match against
    # it's public, and nothing ties it to anna: not her page, her counts, the download, or "yours"
    # (its time is the start of the hour, so it isn't always among the ten latest at /browse)
    assert f"/item/{iid}</loc>" in b.get("/sitemap.xml").text and "anonymous one" in b.get(f"/item/{iid}").text
    mine = a.get("/user/anna").text
    # ... except a bare count: she shared one. Its turns and tokens aren't added to hers,
    # or the totals could be matched against the public traces to find it
    assert "anonymous one" not in mine and "1 trace, 1 of them anonymously" in mine and "0 turns and about 0 tokens" in mine
    assert "yours" not in a.get(f"/item/{iid}").text and "yours" not in a.get("/browse").text
    line = [json.loads(l) for l in b.get("/data/index.jsonl").text.splitlines() if "anonymous one" in l][0]
    assert "author" not in line and "anna" not in json.dumps(line)
    me = a.get("/api/me").json()
    assert (me["traces"], me["anonymous"], me["turns"], me["tokens"]) == (1, 1, 0, 0)
    with A.db() as c:
        kept = c.execute("select prompts, auto from items where pid=?", (iid,)).fetchone()
    assert kept["prompts"] is None and kept["auto"] == 0
    # so she can't delete it; an admin can
    assert a.post(f"/item/{iid}/delete", data={"csrf": ca}, follow_redirects=False).status_code == 404
    assert b.get(f"/item/{iid}").status_code == 200
    # feedback on it counts as feedback on someone else's trace
    b.post(f"/item/{iid}/comment", data={"csrf": cb, "text": "step 1 is fine"})
    assert "1 note" in b.get("/user/ben").text and "contributor" not in b.get(f"/item/{iid}").text
    # the same trace can't be uploaded again, by her or anyone
    assert a.post("/api/draft", json={"title": "again", "content": trace("anon 1")}, headers=h).json()["error"] == "this exact trace is already here"
    # unticking the box on a draft marked anonymous publishes it under the account after all
    i2 = a.post("/api/draft", json={"title": "named after all", "content": trace("anon 2"), "anonymous": True}, headers=h).json()["id"]
    a.post(f"/item/{i2}/publish", data={"csrf": ca, "ack": "yes"}, follow_redirects=False)
    assert "named after all" in a.get("/user/anna").text
    # there's no count of how many she may publish in a day, anonymously or not
    ids = [a.post("/api/draft", json={"title": f"more {i}", "content": trace(f"anon more {i}")}, headers=h).json()["id"] for i in range(2)]
    codes = [a.post(f"/item/{i}/publish", data={"csrf": ca, "ack": "yes", "anonymous": "yes"}, follow_redirects=False).status_code for i in ids]
    assert codes == [303, 303]
    with A.db() as c:
        assert c.execute("select user_id from items where pid=?", (ids[1],)).fetchone()["user_id"] is None   # no account on it
        admin = c.execute("select name from users where is_admin=1").fetchone()["name"]
        c.execute("update users set is_admin=1 where name='ben'")
    assert b.post(f"/item/{iid}/delete", data={"csrf": cb}, follow_redirects=False).status_code == 303
    assert b.get(f"/item/{iid}").status_code == 404
    with A.db() as c:
        c.execute("update users set is_admin=0 where name='ben' and name<>?", (admin,))


def test_the_cli_publishes_anonymously():
    A._hits.clear()
    e, ce = client("cliuser")
    tok = re.search(r'<code class="code">(ct_[^<]+)</code>', e.post("/user/token", data={"csrf": ce}).text).group(1)
    h = {"Authorization": f"Bearer {tok}"}
    api = TestClient(A.app)
    marked = api.post("/api/draft", json={"title": "marked at upload", "content": trace("cli anon 1"), "anonymous": True}, headers=h).json()["id"]
    plain = api.post("/api/draft", json={"title": "asked at publish", "content": trace("cli anon 2")}, headers=h).json()["id"]
    named = api.post("/api/draft", json={"title": "kept under the account", "content": trace("cli anon 3")}, headers=h).json()["id"]
    # left unsaid, a draft goes up the way it was marked
    assert api.post(f"/api/item/{marked}/publish", json={"confirm": "public"}, headers=h).json()["anonymous"] is True
    assert api.post(f"/api/item/{plain}/publish", json={"confirm": "public", "anonymous": True}, headers=h).json()["anonymous"] is True
    assert api.post(f"/api/item/{named}/publish", json={"confirm": "public"}, headers=h).json()["anonymous"] is False
    with A.db() as c:
        owners = [c.execute("select user_id from items where pid=?", (i,)).fetchone()["user_id"] for i in (marked, plain, named)]
    assert owners[0] is None and owners[1] is None and owners[2] is not None
    me = api.get("/api/me", headers=h).json()
    assert (me["traces"], me["anonymous"], me["turns"]) == (3, 2, 1) and me["tokens"] > 0   # turns and tokens: the named one only
    # the cli deletes a trace of its account's, and can't delete one that went up anonymously
    assert api.post(f"/api/item/{marked}/delete", headers=h).status_code == 404
    assert api.post(f"/api/item/{named}/delete", headers=h).json() == {"id": named, "deleted": True, "was": "published"}
    assert api.get(f"/item/{named}").status_code == 404 and api.get(f"/item/{marked}").status_code == 200
    me = api.get("/api/me", headers=h).json()
    assert (me["traces"], me["anonymous"], me["turns"], me["tokens"]) == (2, 2, 0, 0)


def test_an_older_database_lets_traces_lose_their_account(tmp_path):
    import sqlite3, db as D
    path = str(tmp_path / "old.db")
    con = sqlite3.connect(path)
    con.executescript("""
        create table users(id integer primary key, name text unique not null, pw text not null, created real not null,
          about text default '', is_admin integer default 0, api_token text unique);
        create table items(id integer primary key, user_id integer not null, kind text not null, title text not null,
          notes text default '', outcome text default 'unsure', harness text, model text, blob_key text not null,
          bytes integer default 0, search_text text default '', n_msgs integer default 0, n_tools integer default 0,
          sha text unique, created real not null, published real, flags integer default 0, dead integer default 0,
          points integer default 0);
        create index items_pub on items(published);
        create index items_user on items(user_id);
        insert into users(name, pw, created) values('old', 'x', 1);
        insert into items(user_id, kind, title, blob_key, sha, created, published) values(1, 'trace', 'kept', 'k', 's', 1, 2);
    """)
    con.commit(); con.close()
    d = D.DB(path)
    d.init()
    d.init()  # and again changes nothing
    with d() as c:
        it = c.execute("select * from items").fetchone()
        assert it["title"] == "kept" and it["user_id"] == 1 and it["anonymous"] == 0
        c.execute("update items set user_id=null where id=?", (it["id"],))
        cols = {r["name"]: r["notnull"] for r in c.execute("pragma table_info(items)").fetchall()}
        assert cols["user_id"] == 0 and "points" not in cols
        names = {r["name"] for r in c.execute("select name from sqlite_master where type='index' and tbl_name='items'").fetchall()}
        assert {"items_pub", "items_user"} <= names
        assert not c.execute("select 1 from sqlite_master where name='items_old'").fetchall()


def test_a_copy_is_refused_before_it_is_sent(monkeypatch):
    import pytest, boto3, storage
    moto = pytest.importorskip("moto")
    os.environ.update(AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x", AWS_DEFAULT_REGION="us-east-1")
    with moto.mock_aws():
        boto3.client("s3").create_bucket(Bucket="cp-copy")
        monkeypatch.setattr(A, "store", storage.S3Store("cp-copy"))
        e, ce = client("copier")
        f, cf = client("other")
        body = ct.to_sts("pi", "m", [{"role": "user", "content": "a copy"}, {"role": "assistant", "content": "ok"}])
        sha = ct.msgs_sha(ct.detect_and_convert(body)[2])
        ask = {"bytes": len(body.encode()), "sha": sha}
        assert e.post("/api/upload", json=ask, headers={"X-CSRF": ce}).status_code == 200     # nothing there yet
        iid = e.post("/api/draft", json={"title": "the first copy", "content": body}, headers={"X-CSRF": ce}).json()["id"]
        r = e.post("/api/upload", json=ask, headers={"X-CSRF": ce})
        assert r.status_code == 409 and f"/item/{iid}" in r.json()["error"]
        assert f.post("/api/upload", json=ask, headers={"X-CSRF": cf}).json()["error"] == "this exact trace is already here"
        # asking doesn't use up the hour's uploads
        for _ in range(70):
            assert e.post("/api/upload", json=ask, headers={"X-CSRF": ce}).status_code == 409
        assert e.post("/api/upload", json={"bytes": 10}, headers={"X-CSRF": ce}).status_code == 200
        # a draft the cli sends by itself is refused here too when drafts are going unread, before its file travels
        monkeypatch.setattr(A, "AUTO_WAITING", 1)
        r = e.post("/api/upload", json={"bytes": 10, "auto": True}, headers={"X-CSRF": ce})
        assert r.status_code == 423 and "1 drafts are waiting" not in r.json()["error"] and "1 draft is waiting for you" in r.json()["error"]
        assert e.post("/api/upload", json={"bytes": 10}, headers={"X-CSRF": ce}).status_code == 200   # one sent by hand isn't


def test_the_prompt_for_agents():
    c = TestClient(A.app)
    p = c.get("/prompt.txt")
    assert p.status_code == 200 and "__SITE__" not in p.text and "__HOST__" not in p.text and "/skill.md" in p.text and "wait for my answer" in p.text
    import html
    # it says nothing about which sessions, so nobody has to edit it: the agent asks
    assert "Suggest which sessions to share" in p.text and "6 months" not in p.text
    # on the public site it names the site the short way, as people say it
    os.environ["CP_SITE_URL"] = "https://commontraces.org"
    try:
        short = c.get("/prompt.txt").text
    finally:
        del os.environ["CP_SITE_URL"]
    assert short.startswith("Help me share my coding-agent sessions on commontraces.org, using the installed commontraces CLI. "
                            "Read commontraces.org/skill.md first. ") and "https://" not in short
    # the FAQ, the upload page and the steps on the front page all show that one prompt
    faq = c.get("/faq").text
    assert p.text.strip() in html.unescape(faq)
    # every question in the FAQ has an address of its own, and links to it
    heads = re.findall(r'<h2 id="([a-z-]+)"><a href="#([a-z-]+)">', faq)
    assert len(heads) == faq.count("<h2") >= 22 and all(a == b for a, b in heads) and len(set(heads)) == len(heads)
    assert '<h2 id="delete"><a href="#delete">Can I delete a trace?</a></h2>' in faq
    front = html.unescape(c.get("/").text)
    assert p.text.strip() in front and "using the installed commontraces CLI" in front and "works over ssh" not in front
    # the README carries the same prompt, with the public address
    readme = open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "README.md")).read()
    want = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "install", "prompt.txt")).read().replace("__HOST__", "commontraces.org").strip()
    assert want in readme


def test_not_for_storing_files(monkeypatch):
    a, ca = client("stan")
    h = {"X-CSRF": ca}
    rows = [{"type": "user", "sessionId": "s", "uuid": "1", "message": {"role": "user", "content": "keep this " + "ab" * 150_000}},
            {"type": "assistant", "sessionId": "s", "uuid": "2", "message": {"id": "m", "model": "x", "role": "assistant",
                                                                             "content": [{"type": "text", "text": "ok"}]}}]
    r = a.post("/api/draft", json={"title": "a file in disguise", "content": "\n".join(json.dumps(x) for x in rows)}, headers=h)
    assert r.status_code == 422 and "doesn't read like an agent session" in r.json()["error"]
    r = a.post("/api/draft", json={"title": "big notes", "kind": "artifact", "content": "notes " * 200_000}, headers=h)
    assert r.status_code == 413 and "1 MB" in r.json()["error"]
    # ordinary long sessions pass
    words = "the agent read the file and then ran the tests again because one of them failed on the second assertion\n" * 3000
    assert ct.not_a_session(words) is None and ct.not_a_session("x" * 100) is None
    import hashlib
    packed = " ".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(5000))
    assert "packed or random" in ct.not_a_session(packed)
    # an account may upload so many an hour
    with monkeypatch.context() as m:
        m.setattr(A, "UPLOADS_AN_HOUR", 0)
        r = a.post("/api/draft", json={"title": "one too many", "content": trace("one too many")}, headers=h)
        assert r.status_code == 429 and "0 uploads an hour" in r.json()["error"]
    assert A.UPLOADS_AN_HOUR == 500
    # an account may have so many bytes waiting in drafts; what it has published doesn't count, even today's
    monkeypatch.setattr(A, "WAITING_BYTES", 400)
    r = a.post("/api/draft", json={"title": "first of the day", "content": trace("one")}, headers=h)
    assert r.status_code == 200
    second = {"title": "second of the day", "content": trace("two")}
    no = a.post("/api/draft", json=second, headers=h)
    assert no.status_code == 429 and "of drafts waiting" in no.json()["error"]
    a.post(f"/item/{r.json()['id']}/publish", data={"csrf": ca, "ack": "yes"})
    assert a.post("/api/draft", json=second, headers=h).status_code == 200


def test_an_upload_full_of_unclosed_tags_does_not_hold_the_site_up():
    """One message of opening tags that never close took the site seconds at 100 KB and
    four times as long at twice that, and nothing else was answered meanwhile."""
    import time
    a, ca = client("tagger")
    rows = [{"type": "user", "sessionId": "s", "uuid": "1", "message": {"role": "user", "content": "fix the bug " + "<INSTRUCTIONS>" * 20_000}},
            {"type": "assistant", "sessionId": "s", "uuid": "2", "message": {"id": "m", "model": "x", "role": "assistant",
                                                                             "content": [{"type": "text", "text": "done"}]}}]
    t = time.time()
    r = a.post("/api/draft", json={"title": "opened and never closed", "content": "\n".join(json.dumps(x) for x in rows)}, headers={"X-CSRF": ca})
    assert r.status_code in (200, 422) and time.time() - t < 5


def test_pages_are_answered_while_an_upload_is_checked(monkeypatch):
    """The calls the cli makes were `async def`, which run on the one thread that answers
    everybody: while an upload was checked, every page waited (a second or more for the home
    page on a day of many uploads). They're ordinary functions now, checked one at a time."""
    import asyncio, threading
    from fastapi.routing import APIRoute
    assert not [r.path for r in A.app.routes if isinstance(r, APIRoute) and asyncio.iscoroutinefunction(r.endpoint)]
    a, ca = client("first_in_line")
    b, cb = client("second_in_line")
    started, go = threading.Event(), threading.Event()
    def slow(_text):
        started.set()
        go.wait(20)
    monkeypatch.setattr(ct, "gitleaks_left", slow)
    monkeypatch.setattr(A, "TURN_WAIT", 0.05)
    got = {}
    t = threading.Thread(target=lambda: got.update(r=a.post(
        "/api/draft", json={"title": "the first one", "content": trace("first in line")}, headers={"X-CSRF": ca})))
    t.start()
    try:
        assert started.wait(20)
        # meanwhile pages are answered, and an upload that can be refused at a glance is
        assert b.get("/").status_code == 200 and b.get("/browse").status_code == 200
        assert b.post("/api/draft", json={"title": "x", "content": trace("second")}, headers={"X-CSRF": cb}).status_code == 400
        assert TestClient(A.app).post("/api/draft", json={"title": "nobody's upload", "content": trace("second")}).status_code in (401, 403)
        # the next upload waits for its turn, and so does publishing; waiting too long, it's told to come back
        r = b.post("/api/draft", json={"title": "the second one", "content": trace("second in line")}, headers={"X-CSRF": cb})
        assert r.status_code == 429 and r.json()["error"] == A.BUSY
        assert b.post("/api/item/1/publish", json={"confirm": "public"}, headers={"X-CSRF": cb}).json()["error"] == A.BUSY
    finally:
        go.set()
        t.join(20)
    assert got["r"].status_code == 200, got["r"].text
    monkeypatch.setattr(A, "TURN_WAIT", 20)
    r = b.post("/api/draft", json={"title": "the second one", "content": trace("second in line")}, headers={"X-CSRF": cb})
    assert r.status_code == 200, r.text
    assert b.post(f"/api/item/{r.json()['id']}/publish", json={"confirm": "public"}, headers={"X-CSRF": cb}).status_code == 200
    # with a dozen already waiting, one more is told at once
    for _ in range(A.WAITING):
        assert A._waiting.acquire(blocking=False)
    try:
        r = b.post("/api/draft", json={"title": "one too many", "content": trace("thirteenth in line")}, headers={"X-CSRF": cb})
        assert r.status_code == 429 and r.json()["error"] == A.BUSY
    finally:
        for _ in range(A.WAITING):
            A._waiting.release()
    r = b.post("/api/draft", json={"title": "one too many", "content": trace("thirteenth in line")}, headers={"X-CSRF": cb})
    assert r.status_code == 200, r.text


def test_for_search_engines():
    a, ca = client("sara")
    iid = a.post("/api/draft", json={"title": "teach the parser about tabs", "content": trace("in the parser"),
                                     "notes": "It worked on the second try."}, headers={"X-CSRF": ca}).json()["id"]
    assert '<meta name="robots" content="noindex">' in a.get(f"/item/{iid}").text  # a draft
    a.post(f"/item/{iid}/publish", data={"csrf": ca, "ack": "yes"})
    anon = TestClient(A.app)
    page = anon.get(f"/item/{iid}").text
    assert f'<link rel="canonical" href="http://testserver/item/{iid}">' in page and "noindex" not in page
    assert '<meta name="description" content="It worked on the second try.">' in page
    front = anon.get("/").text
    assert "<title>commontraces: real coding-agent traces in the public domain</title>" in front
    assert ("have almost none of these real sessions. The goal of commontraces is to give everyone access to that data "
            "to accelerate open-source LLM research.</p>") in front
    assert "<p><b>Privacy.</b> Our upload CLI redacts keys and personal details locally, on your device." in front
    assert ("<p>Commontraces is a place to share your agent traces, such as your full log of a session with Claude Code, Codex or "
            "another coding agent. Open models need real data to get better, and there is a lot of it sitting on people's laptops.</p>"
            ) in html.unescape(anon.get("/faq").text)
    faq = html.unescape(anon.get("/faq").text)
    assert '<h2 id="hugging-face"><a href="#hugging-face">Why not just upload to Hugging Face?</a></h2>' in faq
    assert '<h2 id="language"><a href="#language">Do my traces have to be in English?</a></h2>' in faq
    assert "Traces in any language are welcome" in faq
    assert "in one place, all under CC0 (public domain). On Hugging Face, agent traces are spread across many separate datasets." in faq
    # the model paragraph names the model the cli installs, and links to it
    assert f'<a href="https://huggingface.co/{ct.DEFAULT_MODEL}">{ct.DEFAULT_MODEL}</a>) made for coding agent traces' in anon.get("/faq").text and "Everything published here is CC0" in front
    assert "<h1>Contribute your agent logs to accelerate open-source LLM development.</h1>" in front
    assert ("Contributors upload their agent traces under CC0 (public domain), after which any person or organization can "
            '<a href="/download-data">download and use</a> them for free.</p>') in front and "the open-weight labs have almost none" in front
    assert "The <a href=\"/faq#cleaning\">FAQ</a> has more on how we protect your privacy.</p>" in front
    assert "source</a>" not in front and "The code for" not in front  # only once the repository is public
    # no search bar at the foot of the page: a link, and the box is on the search page itself
    assert '<input name="q"' not in front and '<a href="/search">search</a>' in front
    assert '<input name="q"' in anon.get("/search").text
    was, A.SOURCE_OK = A.SOURCE_OK, True   # and once it's public, the code is linked
    try:
        assert f'privacy. commontraces is fully <a href="{A.SOURCE_URL}" target="_blank" rel="noopener">open-source</a>.</p>' in anon.get("/").text  # in a new tab
    finally:
        A.SOURCE_OK = was
    # the steps: three ways to install, and the uv one names the package only once it's on PyPI
    assert front.count('name="how"') == 3 and 'id="tab-curl"><pre>curl -fsSL http://testserver/install.sh | sh</pre>' in front
    assert f'id="tab-uv"><pre>uv tool install http://testserver/dl/{A.WHEEL_NAME} && commontraces --site http://testserver login</pre>' in html.unescape(front)
    assert 'id="tab-ps"><pre>irm http://testserver/install.ps1 | iex</pre>' in front
    # installing logs you in, so logging in isn't a step of its own
    assert "Install the cli and log in" in front and "<pre>commontraces login</pre>" not in front and front.count("<li") >= 3
    assert ("on http://testserver, using the installed commontraces CLI. Read http://testserver/skill.md first. "
            "Suggest which sessions to share, and wait for my answer before you clean or upload anything.") in front
    # each of those is a block with a copy button in its corner: three ways to install, logging in, the prompt and the TUI
    assert front.count('<button type="button" class="copy"') == 5 and '<script src="/static/copy.js?v=' in front
    assert 'closest("button.copy")' in anon.get("/static/copy.js").text
    assert "<p>You can ask your agent by pasting this into Claude Code, Codex, Pi, or any other:</p>" in front
    assert "<p>Or upload manually by running the TUI</p>" in front and "<pre>commontraces</pre>" in front
    assert "Each session you select is redacted on your machine. After you review and publish, the trace will be in the public domain." in front
    assert "saved on our servers" not in front      # publishing from the cli needs no draft to open on the site
    was, A.PYPI_OK = A.PYPI_OK, True
    try:
        assert 'id="tab-uv"><pre>uv tool install commontraces && commontraces --site http://testserver login</pre>' in html.unescape(anon.get("/").text)
        os.environ["CP_SITE_URL"] = "https://commontraces.org"
        try:
            assert 'id="tab-uv"><pre>uv tool install commontraces && commontraces login</pre>' in html.unescape(anon.get("/").text)
        finally:
            del os.environ["CP_SITE_URL"]
    finally:
        A.PYPI_OK = was
    # the prompt for someone who hasn't installed anything still starts from the instructions
    assert "Read http://testserver/skill.md first." in anon.get("/prompt.txt").text
    robots = anon.get("/robots.txt").text
    assert "Disallow: /api/" in robots and "Sitemap: http://testserver/sitemap.xml" in robots
    assert f"<loc>http://testserver/item/{iid}</loc>" in anon.get("/sitemap.xml").text
    assert '"@type": "Dataset"' in anon.get("/download-data").text
    assert anon.get("/favicon.ico").headers["content-type"] == "image/png" and "favicon.svg" in front
    # the logo is a blue circle: in the header, and at the top of the README in a light and a dark copy
    assert "header .name::before" in anon.get("/static/style.css").text
    readme = (A.ROOT.parent / "README.md").read_text()
    for name in ("logo.svg", "logo-dark.svg"):
        assert f'"server/static/{name}"' in readme and "<circle" in anon.get(f"/static/{name}").text
    assert "[commontraces.org](https://commontraces.org)" in readme
    # the site has one look, light, whatever the visitor's system is set to
    assert "prefers-color-scheme" not in anon.get("/static/style.css").text
    # a contact address shows in the footer once one is set
    assert "mailto:" not in front
    was_contact, A.CONTACT = A.CONTACT, "team@example.org"
    try:
        assert 'Contact: <a href="mailto:team@example.org">team@example.org</a>' in anon.get("/faq").text
    finally:
        A.CONTACT = was_contact
    assert 'content="noindex"' in a.get("/user/sara").text and 'content="noindex"' in anon.get("/search?q=tabs").text


PNG = ("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")  # one pixel


def test_pictures_come_with_a_trace_and_its_owner_can_leave_them_out():
    a, ca = client("pia")
    b, cb = client("quinn")
    shot = lambda data, kind="image/png": {"type": "image", "source": {"type": "base64", "media_type": kind, "data": data}}
    other = PNG[:-12] + "AAAAAAAAAAA="   # a second picture, so the two aren't one
    rows = [{"type": "user", "sessionId": "s", "cwd": "/Users/jane/p", "message": {"role": "user", "content": [
                {"type": "text", "text": "why is the button off-centre?"}, shot(PNG),
                shot("PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+", "image/svg+xml")]}},      # an SVG can carry script: never kept
            {"type": "assistant", "message": {"id": "m", "model": "claude-x", "role": "assistant", "content": [
                {"type": "text", "text": "Let me look."}, {"type": "tool_use", "id": "t", "name": "Read", "input": {"file_path": "shot.png"}}]}},
            {"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": [shot(other)]}]}}]
    r = a.post("/api/draft", json={"title": "centre a button", "content": "\n".join(json.dumps(x) for x in rows)}, headers={"X-CSRF": ca})
    assert r.status_code == 200, r.text
    iid = r.json()["id"]
    msgs = lambda: [json.loads(x)["message"] for x in a.get(f"/item/{iid}.jsonl").text.splitlines()[1:]]
    m = msgs()
    assert m[0]["content"] == "why is the button off-centre?\n[image 1]\n[file left out: not a PNG, JPEG, GIF or WebP]"
    assert [x["type"] for x in m[0]["attachments"]] == ["image/png"] and m[2]["content"] == "[image 2]"
    page = a.get(f"/item/{iid}").text
    assert "Leave all 2 pictures out" in page and f'data-drop="/item/{iid}/pictures"' in page
    # only its owner, and only while it's a draft
    assert b.post(f"/item/{iid}/pictures", data={"csrf": cb, "n": "1"}).status_code == 404
    assert a.post(f"/item/{iid}/pictures", data={"csrf": ca, "n": "x"}).status_code == 400
    assert a.post(f"/item/{iid}/pictures", data={"csrf": ca, "n": "1"}, follow_redirects=False).status_code == 303
    m = msgs()
    assert m[0]["content"].startswith("why is the button off-centre?\n[image left out: taken out before publishing]")
    assert "attachments" not in m[0] and m[2]["content"] == "[image 1]" and len(m[2]["attachments"]) == 1   # numbered again
    assert "Leave the picture out" in a.get(f"/item/{iid}").text
    assert a.post(f"/item/{iid}/publish", data={"csrf": ca, "ack": "yes"}, follow_redirects=False).status_code == 303
    line = [json.loads(x) for x in b.get("/data/index.jsonl").text.splitlines() if json.loads(x)["id"] == iid][0]
    assert line["pictures"] == 1
    assert 'data-drop' not in b.get(f"/item/{iid}").text and 'data-drop' not in a.get(f"/item/{iid}").text
    assert a.post(f"/item/{iid}/pictures", data={"csrf": ca, "n": "all"}).status_code == 404           # published: it stays as it is
    # the text has its own limit, whatever the pictures weigh
    assert "25 MB" in A.TOO_BIG and A.MAX_BYTES == 25 * 2 ** 20 and ct.MAX_TEXT == 10 * 2 ** 20


def long_trace(tag, asks=4):
    rows = []
    for i in range(asks):
        rows.append({"type": "user", "sessionId": "s", "uuid": f"u{i}", "cwd": "/Users/jane/p",
                     "message": {"role": "user", "content": f"ask {i} about {tag}: " + ("please look at the parser again " * (30 if i == 1 else 1))}})
        rows.append({"type": "assistant", "sessionId": "s", "uuid": f"a{i}",
                     "message": {"id": f"m{i}", "model": "claude-x", "role": "assistant", "content": [{"type": "text", "text": f"done {i}"}]}})
    return "\n".join(json.dumps(r) for r in rows)


def test_a_draft_shows_what_you_asked_and_lasts_a_week():
    a, ca = client("dora")
    b, cb = client("eli")
    h = {"X-CSRF": ca}
    iid = a.post("/api/draft", json={"title": "four asks", "content": long_trace("drafts view")}, headers=h).json()["id"]
    page = a.get("/user/dora").text
    # her own page lists the draft with the first three things she asked, and says how long it has
    assert '<h2 id="drafts">Drafts</h2>' in page and "ask 0 about drafts view" in page and "ask 2 about drafts view" in page
    assert "ask 3 about drafts view" not in page and "and 1 more" in page and "deleted in 6 days" in page
    assert "Nothing published yet." in page and "by itself" not in page
    assert "ask 0 about drafts view" not in b.get("/user/dora").text    # nobody else sees any of it
    # a draft named after its first request, as the cli names them, doesn't show that request twice
    named = a.post("/api/draft", json={"title": "Ask 0 about its own name: please look at the parser again",
                                       "content": long_trace("its own name")}, headers=h).json()["id"]
    page = a.get("/user/dora").text
    assert page.count("sk 0 about its own name") == 1 and "ask 3 about its own name" in page and "ask 0 about drafts view" in page
    assert a.post(f"/api/item/{named}/delete", headers=h).json() == {"id": named, "deleted": True, "was": "draft"}
    # the draft's own page has all four, each a link to its step, and a long one is cut at a word
    draft = a.get(f"/item/{iid}").text
    assert "What you asked in this session (4)" in draft and '<a href="#s7">ask 3 about drafts view:' in draft
    cut = re.search(r'<a href="#s3">(ask 1 about drafts view: [^<]*)</a>', draft).group(1)
    assert cut.endswith(" …") and len(cut) <= 302 and "It's deleted in 6 days" in draft
    with A.db() as c:
        row = c.execute("select prompts, n_turns, n_tokens from items where pid=?", (iid,)).fetchone()
    assert [n for n, _ in json.loads(row["prompts"])] == [1, 3, 5, 7] and row["n_turns"] == 4 and row["n_tokens"] > 100
    # a draft lasts seven days, not one
    with A.db() as c:
        c.execute("update items set created=? where pid=?", (A.time.time() - 6.5 * 86400, iid))
        A.cleanup(c)
        assert c.execute("select 1 from items where pid=?", (iid,)).fetchone()
        c.execute("update items set created=? where pid=?", (A.time.time() - 7.1 * 86400, iid))
        A.cleanup(c)
        assert not c.execute("select 1 from items where pid=?", (iid,)).fetchone()
    # published under her name: its turns and tokens are hers, the prompts aren't kept, and she can delete it from her page
    i2 = a.post("/api/draft", json={"title": "kept and then deleted", "content": long_trace("published")}, headers=h).json()["id"]
    a.post(f"/item/{i2}/publish", data={"csrf": ca, "ack": "yes"}, follow_redirects=False)
    page = a.get("/user/dora").text
    assert "1 trace<" in page and "4 turns and about" in page and f'action="/item/{i2}/delete"' in page and "Drafts</h2>" not in page
    with A.db() as c:
        assert c.execute("select prompts from items where pid=?", (i2,)).fetchone()["prompts"] is None
    assert b.post(f"/item/{i2}/delete", data={"csrf": cb}, follow_redirects=False).status_code == 404   # not his
    assert a.post(f"/item/{i2}/delete", data={"csrf": ca}, follow_redirects=False).status_code == 303
    assert b.get(f"/item/{i2}").status_code == 404 and "0 traces" in a.get("/user/dora").text
    # a trace saved before these were kept gets its counts at the next start
    i3 = a.post("/api/draft", json={"title": "from an older release", "content": long_trace("older", asks=3)}, headers=h).json()["id"]
    with A.db() as c:
        assert c.execute("select n_model_turns from items where pid=?", (i3,)).fetchone()[0] == 3  # the model answered each ask
        c.execute("update items set n_turns=null, n_tokens=null, n_model_turns=null, prompts=null where pid=?", (i3,))
        assert A.backfill(c) >= 1
        row = c.execute("select prompts, n_turns, n_tokens, n_model_turns from items where pid=?", (i3,)).fetchone()
    assert row["n_turns"] == 3 and row["n_tokens"] > 50 and len(json.loads(row["prompts"])) == 3 and row["n_model_turns"] == 3
    # one from before the model's turns were counted has the rest, and gets only that
    with A.db() as c:
        c.execute("update items set n_model_turns=null, n_tokens=7 where pid=?", (i3,))
        assert A.backfill(c) == 1 and A.backfill(c) == 0
        row = c.execute("select n_turns, n_tokens, n_model_turns from items where pid=?", (i3,)).fetchone()
    assert (row["n_turns"], row["n_tokens"], row["n_model_turns"]) == (3, 7, 3)
    # a draft published while it was being counted has moved its file: it waits for the next round, and isn't counted as nothing
    with A.db() as c:
        row = c.execute("select id, blob_key from items where pid=?", (i3,)).fetchone()
        c.execute("update items set n_model_turns=null where id=?", (row["id"],))
    read = A.storage.get_text
    def moved(store, key):
        with A.db() as c:
            c.execute("update items set blob_key=? where id=?", (key + ".moved", row["id"]))
        raise FileNotFoundError(key)
    A.storage.get_text = moved
    try:
        with A.db() as c:
            assert A.backfill(c) == 0
            assert c.execute("select n_model_turns from items where id=?", (row["id"],)).fetchone()[0] is None
    finally:
        A.storage.get_text = read
    with A.db() as c:
        c.execute("update items set blob_key=? where id=?", (row["blob_key"], row["id"]))
        assert A.backfill(c) == 1
        assert c.execute("select n_model_turns from items where id=?", (row["id"],)).fetchone()[0] == 3


def test_drafts_uploaded_by_themselves_stop_when_nobody_reads_them(monkeypatch):
    a, ca = client("fern")
    h = {"X-CSRF": ca}
    monkeypatch.setattr(A, "AUTO_WAITING", 3)
    ids = [a.post("/api/draft", json={"title": f"auto {i}", "content": long_trace(f"auto {i}"), "auto": True}, headers=h).json()["id"]
           for i in range(3)]
    with A.db() as c:
        assert c.execute("select count(*) from items where auto=1 and pid in (?,?,?)", ids).fetchone()[0] == 3
        since = c.execute("select auto_from from users where name='fern'").fetchone()["auto_from"]
    assert since and A.time.time() - since < 60
    # three are waiting: the next one sent by a machine is refused with 423, and one she sends herself isn't
    r = a.post("/api/draft", json={"title": "auto 3", "content": long_trace("auto 3"), "auto": True}, headers=h)
    assert r.status_code == 423 and "3 drafts are waiting for you at http://testserver/account" in r.json()["error"]
    assert a.post("/api/draft", json={"title": "by hand", "content": long_trace("by hand")}, headers=h).status_code == 200
    # her page says which ones arrived by themselves; the draft's page does too
    assert a.get("/user/fern").text.count("by itself") == 3 and "The cli uploaded this one by itself" in a.get(f"/item/{ids[0]}").text
    # opening her drafts counts as reading them
    with A.db() as c:
        assert c.execute("select auto_from from users where name='fern'").fetchone()["auto_from"] is None
    # two weeks of them unopened: refused, until she opens her page
    for i in ids[1:]:
        a.post(f"/item/{i}/delete", data={"csrf": ca})
    with A.db() as c:
        c.execute("update users set auto_from=? where name='fern'", (A.time.time() - 15 * 86400,))
    r = a.post("/api/draft", json={"title": "auto 4", "content": long_trace("auto 4"), "auto": True}, headers=h)
    assert r.status_code == 423 and "you haven't opened your drafts in two weeks, so automatic uploads are paused" in r.json()["error"]
    a.get("/user/fern")
    assert a.post("/api/draft", json={"title": "auto 4", "content": long_trace("auto 4"), "auto": True}, headers=h).status_code == 200
    # what's waiting counts against the bytes an account may park here
    with A.db() as c:
        c.execute("update items set created=? where user_id=(select id from users where name='fern')", (A.time.time() - 2 * 86400,))
        waiting = c.execute("select sum(bytes) from items where user_id=(select id from users where name='fern')").fetchone()[0]
    monkeypatch.setattr(A, "WAITING_BYTES", waiting + 100)   # room for this upload by itself, but not on top of what waits
    r = a.post("/api/draft", json={"title": "one too many", "content": long_trace("one too many")}, headers=h)
    assert r.status_code == 429 and "of drafts waiting" in r.json()["error"]


def test_email_is_optional(monkeypatch):
    """An account needs no email. With one, confirmed, a forgotten password can be reset,
    and a ticked box brings a reminder about once a month. Without a mail service, the
    site doesn't ask at all."""
    import html
    A._hits.clear()
    sent = []
    monkeypatch.setattr(A, "mail_out", lambda to, subject, text, headers=None: sent.append((to, subject, text, headers)))
    link = lambda text, path: re.search(r"http://testserver(/%s\?t=\S+)" % path, text).group(1)
    def row(name):
        with A.db() as c:
            return c.execute("select * from users where name=?", (name,)).fetchone()

    # no mail service: no field, no reset page, and an address sent anyway isn't kept
    monkeypatch.setattr(A.mail, "KEY", ""); monkeypatch.setattr(A.mail, "FROM", "")
    anon = TestClient(A.app)
    page = anon.get("/login").text
    assert 'name="email"' not in page and "Forgot your password" not in page and "We don't collect email addresses" in page
    assert "never on traces you share" in page and "turn that on in your profile" not in page
    assert anon.get("/forgot").status_code == 404 and "Do I need to give an email" not in anon.get("/faq").text
    off = TestClient(A.app)
    off.post("/signup", data={"terms": "yes", "name": "nomail", "pw": "password123", "email": "kept@example.org", "news": "yes"})
    assert row("nomail")["email"] is None and not sent and 'id="email"' not in off.get("/account").text

    # with one: the form offers it, with the box unticked
    monkeypatch.setattr(A.mail, "KEY", "re_test"); monkeypatch.setattr(A.mail, "FROM", "commontraces <noreply@example.org>")
    page = anon.get("/login").text
    assert '<input name="email" type="email" placeholder="email (optional)"' in page and "Forgot your password" in page
    assert '<input type="checkbox" name="news" value="yes"> Email me a reminder if I haven\'t uploaded in a month' in html.unescape(page) and "You don't need an email" in html.unescape(page)
    assert '<h2 id="email"><a href="#email">Do I need to give an email?</a></h2>' in anon.get("/faq").text
    # an account without one works as before
    plain = TestClient(A.app)
    assert plain.post("/signup", data={"terms": "yes", "name": "plain", "pw": "password123"}, follow_redirects=False).status_code == 303
    assert row("plain")["email"] is None and not sent
    r = plain.post("/signup", data={"terms": "yes", "name": "typo", "pw": "password123", "email": "not an address"}, follow_redirects=False)
    assert "doesn%27t+look+like+an+email" in r.headers["location"] and row("typo") is None

    # signing up with an address sends a link, and nothing counts until the button on its page is pressed
    e = TestClient(A.app)
    e.post("/signup", data={"terms": "yes", "name": "wren", "pw": "password123", "email": "Wren@Example.org", "news": "yes"})
    u = row("wren")
    assert (u["email"], u["email_ok"], u["email_news"]) == ("Wren@Example.org", 0, 1)
    to, subject, text, headers = sent.pop()
    assert to == "Wren@Example.org" and subject == "Confirm your email for commontraces" and '"wren"' in text and not sent
    assert "Because you ticked the box" in text and "three days" in text and "password resets" in text
    acct = e.get("/account").text
    assert "Not confirmed yet" in acct and 'name="news" value="yes" checked' in acct and "Send the link again" in acct
    path = link(text, "confirm")
    page = anon.get(path)   # opened by anyone, even a mail scanner: a page with a button
    assert "Confirm Wren@Example.org for the account wren?" in page.text and row("wren")["email_ok"] == 0
    assert page.headers["referrer-policy"] == "no-referrer" and page.headers["cache-control"] == "no-store" and "noindex" in page.text
    # a reset link isn't sent to an address nobody has confirmed
    anon.post("/forgot", data={"who": "wren"}); anon.post("/forgot", data={"who": "wren@example.org"})
    assert not sent
    tok = path.split("t=")[1]
    assert "is confirmed for the account wren" in anon.post("/confirm", data={"t": tok}).text and row("wren")["email_ok"] == 1
    assert "This link is too old" in anon.get("/confirm?t=" + tok[:-1] + ("0" if tok[-1] != "0" else "1")).text   # a changed link
    assert "Confirmed. We use it for password resets, and for the reminder and news you asked for." in e.get("/account").text

    # forgotten password: by name or by address, and the answer never says whether there was an account
    A._hits.clear()
    for who in ("WREN", "wren@example.ORG", "nobody", "nobody@example.org", "plain"):
        r = anon.post("/forgot", data={"who": who}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/forgot?sent=1"
    assert "If that account has a confirmed email" in anon.get("/forgot?sent=1").text
    assert "too+many+tries" in anon.post("/forgot", data={"who": "wren"}, follow_redirects=False).headers["location"]   # five an hour from one place
    A._hits.clear()
    assert [m[0] for m in sent] == ["Wren@Example.org"] * 2 and sent[0][1] == "Reset your commontraces password"
    path = link(sent[0][2], "reset"); sent.clear()
    assert "A new password for the account wren" in anon.get(path).text
    tok = path.split("t=")[1]
    assert "use at least 8 characters" in anon.post("/reset", data={"t": tok, "new": "short"}).text
    other = TestClient(A.app)   # she was logged in somewhere else too
    other.post("/login", data={"name": "wren", "pw": "password123"})
    assert other.get("/account", follow_redirects=False).status_code == 200
    fresh = TestClient(A.app)
    r = fresh.post("/reset", data={"t": tok, "new": "a new password"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/account?changed=password"
    assert "Password changed." in fresh.get("/account?changed=password").text
    assert other.get("/account", follow_redirects=False).status_code == 303       # the other browser is logged out
    assert "wrong+name+or+password" in anon.post("/login", data={"name": "wren", "pw": "password123"}, follow_redirects=False).headers["location"]
    assert anon.post("/login", data={"name": "wren", "pw": "a new password"}, follow_redirects=False).headers["location"] == "/"
    assert "too old, or it has been used" in anon.get(path).text                   # the link worked once
    assert "too old, or it has been used" in anon.post("/reset", data={"t": tok, "new": "yet another one"}).text
    # a link past its hour
    real = A.time.time
    monkeypatch.setattr(A.time, "time", lambda: real() - 3700)
    old = A.mail_token("reset", row("wren"))
    monkeypatch.setattr(A.time, "time", real)
    assert "too old, or it has been used" in anon.get("/reset?t=" + old).text

    # the account page: a new address takes the password; the box alone doesn't
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', fresh.get("/account").text).group(1)
    assert fresh.post("/user/email", data={"csrf": csrf, "email": "new@example.org", "pw": "wrong"}).status_code == 400
    assert fresh.post("/user/email", data={"csrf": csrf, "email": "nope", "pw": "a new password"}).status_code == 400
    assert row("wren")["email"] == "Wren@Example.org" and not sent
    r = fresh.post("/user/email", data={"csrf": csrf, "email": "wren@example.org"}, follow_redirects=False)   # same address, box unticked
    assert r.headers["location"] == "/account?email=saved#email" and row("wren")["email_news"] == 0 and row("wren")["email_ok"] == 1
    fresh.post("/user/email", data={"csrf": csrf, "email": "wren@example.org", "news": "yes"})
    assert row("wren")["email_news"] == 1
    old_confirm = A.mail_token("confirm", row("wren"))
    r = fresh.post("/user/email", data={"csrf": csrf, "email": "new@example.org", "pw": "a new password", "news": "yes"}, follow_redirects=False)
    assert r.headers["location"] == "/account?email=sent#email"
    u = row("wren")
    assert (u["email"], u["email_ok"]) == ("new@example.org", 0) and sent.pop()[0] == "new@example.org"
    assert "We sent a confirmation link to new@example.org" in fresh.get("/account?email=sent").text
    assert "This link is too old" in anon.get("/confirm?t=" + old_confirm).text    # the link for the old address is dead
    for other_visitor in (TestClient(A.app), plain):   # nobody else sees it: not a visitor, not another account
        page = other_visitor.get("/user/wren").text
        assert "example.org" not in page and 'id="email"' not in page and "<td>wren</td>" in page
    fresh.post("/user/email/again", data={"csrf": csrf})
    # a handful of links an hour to one address, however often the button is pressed
    codes = [fresh.post("/user/email/again", data={"csrf": csrf}, follow_redirects=False).status_code for _ in range(5)]
    assert codes[-1] == 429 and len(sent) < 6
    A._hits.clear()
    anon.post("/confirm", data={"t": link(sent.pop()[2], "confirm").split("t=")[1]})
    assert row("wren")["email_ok"] == 1

    # the reminder: a month after the last upload, three times at most, and an upload starts the count again
    monkeypatch.setenv("CP_SITE_URL", "http://testserver")
    posted = []
    monkeypatch.setattr(A.mail, "send", lambda to, subject, text, headers=None: posted.append((to, subject, text, headers)) or True)
    assert A.send_reminders() == 0
    def ago(days):
        with A.db() as c:
            c.execute("update users set news_at=? where name='wren'", (real() - days * 86400,))
    ago(29); assert A.send_reminders() == 0
    ago(31); assert A.send_reminders() == 1 and A.send_reminders() == 0
    to, subject, text, headers = posted.pop()
    assert to == "new@example.org" and subject == "A reminder from commontraces" and "run `commontraces` and pick some" in text and "in a month" in text
    stop = link(text, "unsubscribe")
    assert headers == {"List-Unsubscribe": f"<http://testserver{stop}>", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}
    ago(31); assert A.send_reminders() == 1
    ago(31); assert A.send_reminders() == 1
    ago(31); assert A.send_reminders() == 0 and row("wren")["news_n"] == 3          # three in a row, then quiet
    h = {"X-CSRF": re.search(r'data-csrf="([0-9a-f]+)"', fresh.get("/contribute").text).group(1)}
    assert fresh.post("/api/draft", json={"title": "after a reminder", "content": trace("reminded")}, headers=h).status_code == 200
    assert row("wren")["news_n"] == 0 and real() - row("wren")["news_at"] < 60 and A.send_reminders() == 0
    ago(31); posted.clear(); assert A.send_reminders() == 1
    # the link in it: opening it changes nothing, the button stops the mails, and so does a mail program's own button
    assert "Stop reminders and news to new@example.org?" in anon.get(stop).text and row("wren")["email_news"] == 1
    assert "We won't send reminders or news" in anon.post("/unsubscribe", data={"t": stop.split("t=")[1]}).text
    assert row("wren")["email_news"] == 0 and row("wren")["email"] == "new@example.org"
    ago(31); assert A.send_reminders() == 0
    fresh.post("/user/email", data={"csrf": csrf, "email": "new@example.org", "news": "yes"})
    assert anon.post(stop, data={"List-Unsubscribe": "One-Click"}).status_code == 200 and row("wren")["email_news"] == 0
    assert "nothing to stop" in anon.get("/unsubscribe?t=stop.1.0.abc").text

    # news goes to the people who ticked the box, and only when it's told to send
    import news
    fresh.post("/user/email", data={"csrf": csrf, "email": "new@example.org", "news": "yes"})
    body = os.path.join(tempfile.mkdtemp(), "news.txt")
    open(body, "w").write("The data is on Hugging Face now.\n")
    posted.clear()
    assert news.main(["An update", body]) == 0 and not posted
    assert news.main(["An update", body, "--to", "me@example.org"]) == 0 and posted.pop()[0] == "me@example.org"
    monkeypatch.setattr(news.time, "sleep", lambda s: None)
    assert news.main(["An update", body, "--send"]) == 0
    assert [m[0] for m in posted] == ["new@example.org"] and "The data is on Hugging Face now." in posted[0][2]
    assert "/unsubscribe?t=stop." in posted[0][2] and "List-Unsubscribe" in posted[0][3]

    # taking the address off the account
    r = fresh.post("/user/email", data={"csrf": csrf, "email": ""}, follow_redirects=False)
    u = row("wren")
    assert r.headers["location"] == "/account?email=removed#email" and (u["email"], u["email_ok"], u["email_news"]) == (None, 0, 0)
    assert "nothing to stop" in anon.get(stop).text
    # nothing about an address is in what the site hands to the cli or shows other people
    assert "email" not in json.dumps(fresh.get("/api/me").json())


def test_mail_goes_to_the_service(monkeypatch):
    import io, urllib.error
    import mail as M
    seen = {}
    class Answer:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
    def urlopen(req, timeout=None):
        seen.update(url=req.full_url, headers={k.lower(): v for k, v in req.header_items()}, body=json.loads(req.data), timeout=timeout)
        return Answer()
    monkeypatch.setattr(M.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(M, "KEY", ""); monkeypatch.setattr(M, "FROM", "")
    assert not M.on() and M.send("a@example.org", "s", "t") is False and not seen    # off: nothing leaves
    monkeypatch.setattr(M, "KEY", "re_test"); monkeypatch.setattr(M, "FROM", "commontraces <noreply@example.org>")
    assert M.on() and M.send("a@example.org", "Subject", "Text", {"List-Unsubscribe": "<https://x/y>"}) is True
    assert seen["url"] == "https://api.resend.com/emails" and seen["headers"]["authorization"] == "Bearer re_test"
    assert seen["headers"]["user-agent"] == "commontraces-site/1" and seen["timeout"] == 15
    assert seen["body"] == {"from": "commontraces <noreply@example.org>", "to": ["a@example.org"], "subject": "Subject", "text": "Text",
                            "headers": {"List-Unsubscribe": "<https://x/y>"}}
    # a refusal is logged by its name, without the address, and nothing is raised
    def refuse(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 422, "no", {}, io.BytesIO(b'{"name": "validation_error", "message": "bad a@example.org"}'))
    monkeypatch.setattr(M.urllib.request, "urlopen", refuse)
    err = io.StringIO()
    monkeypatch.setattr(M.sys, "stderr", err)
    assert M.send("a@example.org", "s", "t") is False
    assert err.getvalue() == "mail: the service answered 422 validation_error\n"
    def down(req, timeout=None):
        raise OSError("unreachable")
    monkeypatch.setattr(M.urllib.request, "urlopen", down)
    assert M.send("a@example.org", "s", "t") is False and "example.org" not in err.getvalue()


def test_browse_is_the_latest_ten_and_has_no_pages():
    """The home page lists the latest five and /browse the latest ten. Neither has a second
    page: everything is in the download."""
    import time
    a, ca = client("lister")
    for i in range(12):
        iid = a.post("/api/draft", json={"title": f"numbered {i:02d}", "content": trace(f"n{i}")}, headers={"X-CSRF": ca}).json()["id"]
        assert a.post(f"/item/{iid}/publish", data={"csrf": ca, "ack": "yes"}, follow_redirects=False).status_code == 303
        with A.db() as c:  # a second apart, so "newest first" has an order to check
            c.execute("update items set published=? where pid=?", (time.time() + 100 + i, iid))
    v = TestClient(A.app)
    page = v.get("/browse").text
    assert '<h2 id="latest">Latest contributions <span class="when">(' in page
    rows = page.split('<ol class="items"')[1].split("</ol>")[0]
    assert rows.count("<li>") == A.BROWSE_LATEST == 10
    assert [f"numbered {i:02d}" in rows for i in range(12)] == [False, False] + [True] * 10
    assert rows.index("numbered 11") < rows.index("numbered 02")                 # newest first
    assert ">More<" not in page and "p=2" not in page                             # and nothing to page through
    again = v.get("/browse?p=2").text                                             # an old link to page two shows the same ten
    assert again.split('<ol class="items"')[1].split("</ol>")[0].count("<li>") == 10 and "numbered 11" in again
    home = v.get("/").text
    assert home.split('<ol class="items"')[1].split("</ol>")[0].count("<li>") == A.HOME_LATEST == 5
    assert '<p><a href="/browse">More</a></p>' in home and "Browse all" not in home


def test_a_link_to_the_site_shows_a_card():
    """What X, LinkedIn, Slack and the like draw for a link: a 1200 by 630 picture of the logo
    with one line under it, named by an absolute address on every public page."""
    import re, struct
    c = TestClient(A.app)
    home = c.get("/").text
    m = re.search(r'<meta property="og:image" content="([^"]+)">', home)
    assert m and m.group(1).startswith("http://testserver/static/card.png?v=")
    assert f'<meta name="twitter:image" content="{m.group(1)}">' in home
    assert '<meta name="twitter:card" content="summary_large_image">' in home
    assert '<meta property="og:image:width" content="1200">' in home and '<meta property="og:image:height" content="630">' in home
    for path in ("/faq", "/browse", "/download-data"):
        assert m.group(0) in c.get(path).text
    png = c.get(m.group(1).replace("http://testserver", ""))
    assert png.status_code == 200 and png.headers["content-type"] == "image/png" and len(png.content) < 300_000
    assert png.content[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", png.content[16:24]) == (1200, 630)
    # the picture is drawn from static/card.html: the name, and a line that is also its alt text
    card = (A.ROOT / "static" / "card.html").read_text(encoding="utf-8")
    line = re.search(r"<p>(.*?)</p>", card).group(1)
    assert '<div class="name"><i></i>commontraces</div>' in card and card.count("<p>") == 1 and "<h1>" not in card
    assert f'<meta property="og:image:alt" content="commontraces: {line}">' in home


def test_the_upload_page_knows_the_same_generic_usernames_as_the_cli():
    import re
    js = (A.ROOT / "static" / "submit.js").read_text()
    listed = re.search(r"const GENERIC_USERS = new Set\(\[(.*?)\]\);", js, re.S).group(1)
    assert set(re.findall(r'"([^"]+)"', listed)) == set(ct.GENERIC_USERS)


def test_browser_email_hints_agree_with_cli():
    import shutil, subprocess, pytest
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is needed to run the browser scorer")
    contexts = [
        ("result=-(", "(v@obj.matrix_world)[1])"), ("", ""), ('email = "', '"'),
        ("mailto:", "?subject=hello"), ("MAILTO=", ""), ("user.email=", ""),
        ("import numpy as np\r\n" + "x = f(a)\n" * 8 + "out = ", "(x.T)"),
        ("x" * 520 + "\nresult=-(", "(v@obj.matrix_world)[1])\n" + "x" * 520),
        ("函式 🌿 " * 130 + "\naxis = ", "(v)"),
    ]
    source = (A.ROOT / "static" / "email-context.js").read_text(encoding="utf-8")
    script = """
        import fs from 'node:fs';
        const {source, model, contexts} = JSON.parse(fs.readFileSync(0, 'utf8'));
        const url = 'data:text/javascript;base64,' + Buffer.from(source).toString('base64');
        const check = (await import(url)).emailReviewer(model);
        console.log(JSON.stringify(contexts.map(([left, right]) => check(left, right))));
    """
    data = json.dumps(dict(source=source, model=ct.EMAIL_CONTEXT, contexts=contexts))
    result = subprocess.check_output([node, "--input-type=module", "-e", script], input=data.encode())
    assert json.loads(result) == [ct.email_looks_like_code(*pair) for pair in contexts]


def test_a_profile_is_public_only_when_its_owner_says_so():
    A._hits.clear()
    a, ca = client("petra")
    anon = TestClient(A.app)
    h = {"X-CSRF": ca}
    def share(words, how=""):
        iid = a.post("/api/draft", json={"title": "title of " + words, "content": trace(words)}, headers=h).json()["id"]
        a.post(f"/item/{iid}/publish", data={"csrf": ca, "ack": "yes", **({"anonymous": "yes"} if how else {})})
        return iid
    iid = share("petra's first")
    numbers = lambda page: re.findall(r"<dt>([^<]+)</dt><dd>([^<]+)</dd>", page)
    # an old setting doesn't count, and nobody can turn it on for someone else
    with A.db() as c:
        c.execute("update users set show_stats=1, show_traces=1 where name='petra'")
    assert numbers(anon.get("/user/petra").text) == [] and "make it public" in a.get("/account").text
    assert anon.post("/user/profile", data={"public": "yes"}, follow_redirects=False).headers["location"] == "/login"
    assert a.post("/user/profile", data={"public": "yes"}).status_code == 403  # no csrf
    assert numbers(anon.get("/user/petra").text) == [] and "make it public" not in anon.get("/user/petra").text
    # public: the numbers, for anyone with the link, and no trace of which traces they are
    r = a.post("/user/profile", data={"csrf": ca, "public": "yes"}, follow_redirects=False)
    assert r.headers["location"] == "/account#profile" and "Public at" in a.get("/account").text
    page = anon.get("/user/petra").text
    with A.db() as c:
        it = c.execute("select n_turns, n_model_turns, n_tokens from items where pid=?", (iid,)).fetchone()
    assert numbers(page) == [("Traces", "1"), ("User turns", str(it["n_turns"])), ("Model turns", str(it["n_model_turns"])),
                             ("Estimated Tokens", f"{it['n_tokens']:,}")]
    assert iid not in page and "title of" not in page and "noindex" in page
    assert '<meta property="og:description" content="petra on ' in page and ": 1 trace, " in page
    assert "/user/" not in anon.get("/robots.txt").text  # a site that shows a preview of a link has to be let in
    # its owner sees the same page there, and drafts and the rest at /account
    assert numbers(a.get("/user/petra").text) == numbers(page) and "This is what everyone sees" in a.get("/user/petra").text
    assert "title of" in a.get("/account").text and "This is what everyone sees" not in page
    # a draft and an anonymous trace change nothing on it
    a.post("/api/draft", json={"title": "not yet", "content": trace("petra's draft")}, headers=h)
    share("petra's secret", "anonymous")
    assert numbers(anon.get("/user/petra").text) == numbers(page) and "1 of them anonymously" in a.get("/account").text
    # and back
    a.post("/user/profile", data={"csrf": ca, "public": "no"})
    assert numbers(anon.get("/user/petra").text) == [] and "make it public" in a.get("/account").text


def test_a_profile_lists_traces_only_when_its_owner_says_so(monkeypatch):
    A._hits.clear()
    a, ca = client("quill")
    anon, h = TestClient(A.app), {"X-CSRF": ca}
    def draft(words):
        return a.post("/api/draft", json={"title": "title of " + words, "content": trace(words)}, headers=h).json()["id"]
    def publish(iid, **how):
        a.post(f"/item/{iid}/publish", data={"csrf": ca, "ack": "yes", **how})
        return iid
    turn = lambda **what: a.post("/user/profile", data={"csrf": ca, **what})
    listed = lambda q="": re.findall(r'<a href="/item/([a-z0-9]+)">', anon.get("/user/quill" + q).text)
    one, two = publish(draft("quill one")), publish(draft("quill two"))
    secret, waiting = publish(draft("quill secret"), anonymous="yes"), draft("quill waiting")
    # the list needs a public profile, and a public profile doesn't have one by itself
    turn(traces="yes")
    assert listed() == [] and "list my traces" not in a.get("/account").text
    turn(public="yes")
    assert listed() == [] and "list my traces" in a.get("/account").text and "Your public profile lists" not in a.get(f"/item/{waiting}").text
    turn(traces="yes")
    assert listed() == [two, one] and "stop listing them" in a.get("/account").text     # newest first; no draft, nothing anonymous
    assert "Your public profile lists your traces" in a.get(f"/item/{waiting}").text     # said before one more is published
    # and nowhere else says whose they are
    for path in (f"/item/{one}", f"/item/{one}.jsonl", "/browse", "/", "/search?q=title", "/data/index.jsonl"):
        r = anon.get(path)
        assert r.status_code == 200 and "/user/quill" not in r.text and '"quill"' not in r.text and ">quill<" not in r.text, path
    # a page at a time
    monkeypatch.setattr(A, "PROFILE_PAGE", 1)
    assert listed() == [two] and listed("?p=2") == [one] and listed("?p=3") == [] and listed("?p=-4") == [two]
    assert 'href="?p=2"' in anon.get("/user/quill").text and "More" not in anon.get("/user/quill?p=2").text
    monkeypatch.undo()
    # hidden or deleted, a trace leaves it
    with A.db() as c:
        c.execute("update items set dead=1 where pid=?", (one,))
    assert listed() == [two]
    # private takes the list away for good: public again doesn't bring it back
    turn(public="no")
    assert listed() == []
    turn(public="yes")
    assert listed() == [] and "list my traces" in a.get("/account").text


def test_metrics_count_what_is_public_hour_by_hour():
    import time
    KEYS = ("turns", "model_turns", "tokens", "traces", "users")
    def fresh():
        A._metrics["at"] = 0  # a count is kept for a minute; this asks for a new one
        return A.metrics_data()
    total = lambda d: {k: sum(d[k]) for k in KEYS}
    def during(d, key, hour):  # what a count has for one hour, whichever hour it starts at
        i = hour - d["start"] // 3600
        return d[key][i] if 0 <= i < len(d[key]) else 0
    a, ca = client("meter")
    d0 = fresh()
    assert d0["start"] % 3600 == 0 and d0["start"] <= d0["now"] < d0["start"] + 3600 * len(d0["traces"])
    assert len({len(d0[k]) for k in KEYS}) == 1                       # an entry for every hour from the first to this one
    with A.db() as c:
        assert total(d0)["users"] == c.execute("select count(*) from users").fetchone()[0]
    # a draft is nobody's business but its owner's, so it isn't counted
    iid = a.post("/api/draft", json={"title": "counted once it is public", "content": trace("metrics one")}, headers={"X-CSRF": ca}).json()["id"]
    assert total(fresh()) == total(d0)
    a.post(f"/item/{iid}/publish", data={"csrf": ca, "ack": "yes"})
    with A.db() as c:
        it = c.execute("select id, n_turns, n_model_turns, n_tokens, published from items where pid=?", (iid,)).fetchone()
    d1 = fresh()
    assert it["n_turns"] == 1 and it["n_model_turns"] == 1 and it["n_tokens"] > 0
    assert total(d1) == {**total(d0), "traces": total(d0)["traces"] + 1, "turns": total(d0)["turns"] + 1,
                         "model_turns": total(d0)["model_turns"] + 1,  # what the person asked, and what the model answered
                         "tokens": total(d0)["tokens"] + it["n_tokens"]}
    # it is counted in the hour it was published, to the last moment of that hour
    hour = d1["now"] // 3600 - 3
    with A.db() as c:
        c.execute("update items set published=? where id=?", (hour * 3600 + 3599.9, it["id"]))
    d2 = fresh()
    assert total(d2) == total(d1) and during(d2, "traces", hour) == during(d1, "traces", hour) + 1
    assert during(d2, "traces", hour + 1) == during(d1, "traces", hour + 1)
    assert during(d2, "traces", int(it["published"] // 3600)) == during(d1, "traces", int(it["published"] // 3600)) - 1
    assert during(d2, "tokens", hour) == during(d1, "tokens", hour) + it["n_tokens"]
    # an account made before anything else moves the start back, and every hour since is there
    with A.db() as c:
        c.execute("update users set created=? where name='meter'", (d2["start"] - 2 * 3600 - 1,))
    d3 = fresh()
    assert d3["start"] == d2["start"] - 3 * 3600 and d3["users"][0] == 1
    assert d3["traces"][:3] == [0, 0, 0] and d3["traces"][3:] == d2["traces"]
    # the page carries the same counts, and the address that the page asks every minute gives them too
    anon = TestClient(A.app)
    page = anon.get("/progress")
    assert anon.get("/metrics", follow_redirects=False).headers["location"] == "/progress"  # what it was called before
    assert page.status_code == 200 and "noindex" not in page.text and re.search(r'<link rel="canonical" href="[^"]*/progress">', page.text)
    assert json.loads(html.unescape(re.search(r'<script type="application/json" id="metrics-data">(.*?)</script>', page.text, re.S).group(1))) == d3
    assert f'<b>{total(d3)["traces"]:,}</b>' in page.text and "/static/metrics.js?v=" in page.text
    assert re.findall(r'<section class="chart" data-key="(\w+)"', page.text) == ["turns", "tokens", "traces", "users"]
    assert "<h2>Estimated Tokens</h2>" in page.text and "<table" not in page.text
    # turns are two lines in one plot: the person's and the model's
    assert f'<b>{total(d3)["turns"]:,}</b> user turns' in page.text and f'<b>{total(d3)["model_turns"]:,}</b> model turns' in page.text
    assert 'data-key="turns" data-also="model_turns"' in page.text
    r = anon.get("/metrics.json")
    assert r.json() == d3 and r.headers["cache-control"] == "no-store"
    assert "/progress</loc>" in anon.get("/sitemap.xml").text and '<a href="/progress">progress</a>' in anon.get("/").text
    # a count is reused for a minute, however many people ask
    b, cb = client("meter2")
    assert A.metrics_data() is d3 and total(fresh())["users"] == total(d3)["users"] + 1
    # hidden or deleted, a trace leaves the counts
    with A.db() as c:
        c.execute("update items set dead=1 where id=?", (it["id"],))
    assert total(fresh())["traces"] == total(d1)["traces"] - 1
    with A.db() as c:
        c.execute("update items set dead=0 where id=?", (it["id"],))
    assert total(fresh())["traces"] == total(d1)["traces"]
    a.post(f"/item/{iid}/delete", data={"csrf": ca})
    assert total(fresh())["traces"] == total(d1)["traces"] - 1 and total(A.metrics_data())["tokens"] == total(d0)["tokens"]


def test_a_trace_where_the_model_never_answered_is_refused():
    c, csrf = client("noreply")
    def send(*replies, harness="pi"):
        msgs = [{"role": "user", "content": "look at my files " + str(len(replies))}, *({"role": "assistant", **r} for r in replies)]
        return c.post("/api/draft", json={"title": "look at my files", "content": ct.to_sts(harness, None, msgs)}, headers={"X-CSRF": csrf})
    blank = {"content": "", "model": "m"}
    for harness in ("pi", "codex"):
        r = send(blank, blank, harness=harness)
        assert r.status_code == 400 and "one model reply" in r.text
    assert send({"content": "\n\n"}).status_code == 400
    assert send({"content": "", "reasoningContent": "[reasoning]"}).status_code == 400   # only a stand-in for it
    # in the other formats too, where a blank step is still read as one
    raw = json.dumps({"messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": ""}]})
    assert c.post("/api/draft", json={"title": "say hi", "content": raw}, headers={"X-CSRF": csrf}).status_code == 400
    # any one of text, reasoning or a tool call is an answer
    assert send(blank, {"content": "hello"}).status_code == 200
    assert send({"content": "", "reasoningContent": "hmm"}).status_code == 200
    assert send({"content": "", "toolCalls": [{"id": "t", "function": {"name": "read", "arguments": "{}"}}]}).status_code == 200
