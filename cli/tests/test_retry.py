"""An upload is tried twice more when the site fails or can't be reached, and never saved twice."""
import http.server
import json
import pathlib
import sys
import threading

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import commontraces as ct  # noqa: E402

TRACE = "\n".join(json.dumps(x) for x in (
    {"type": "user", "sessionId": "s", "uuid": "1", "message": {"role": "user", "content": "fix the bug"}},
    {"type": "assistant", "sessionId": "s", "uuid": "2",
     "message": {"id": "m", "model": "x", "role": "assistant", "content": [{"type": "text", "text": "done"}]}}))


@pytest.fixture
def site(monkeypatch):
    """A small site with a bucket. plan says what happens to each request for a path, in order:
    a status, "drop" (hang up without an answer) or "lost" (do it, then hang up). After that, all is well."""
    class Site:
        plan, seen, saved, keys = {}, [], [], []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def answer(self, status, d):
            body = json.dumps(d).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            path = "/bucket" if self.path.startswith("/bucket") else self.path
            body = self.rfile.read(int(self.headers["Content-Length"]))
            Site.seen.append(path)
            todo = Site.plan.get(path) or []
            what = todo.pop(0) if todo else 200
            if what == "drop":
                return self.close_connection_now()
            if isinstance(what, tuple):
                return self.answer(what[0], {"error": what[1]})
            if what != 200 and what != "lost":
                return self.answer(what, {"error": "no"})
            if path == "/api/upload":
                if Site.saved:
                    return self.answer(409, {"error": f"you've already uploaded this one: {Site.url}/item/k7mq2x9d44"})
                Site.keys.append(f"k{len(Site.keys)}")
                return self.answer(200, {"key": Site.keys[-1], "url": f"{Site.url}/bucket/{Site.keys[-1]}", "headers": {}})
            if path == "/bucket":
                return self.answer(200, {})
            Site.saved.append(json.loads(body)["key"])
            if what == "lost":
                return self.close_connection_now()
            self.answer(200, {"id": "k7mq2x9d44", "review_url": "/item/k7mq2x9d44"})

        do_PUT = do_POST

        def close_connection_now(self):
            self.close_connection = True

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Site.url = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Site.waits = []
    monkeypatch.setattr(ct.time, "sleep", Site.waits.append)
    yield Site
    server.shutdown()
    server.server_close()


def upload(site):
    return ct.upload_draft(site.url, "tok", TRACE, "a title")


@pytest.mark.parametrize("path", ["/api/upload", "/bucket", "/api/draft"])
@pytest.mark.parametrize("how", [502, "drop"])
def test_two_failures_and_then_it_goes_through(site, capsys, path, how):
    site.plan = {path: [how, how]}
    assert upload(site) == {"id": "k7mq2x9d44", "review_url": site.url + "/item/k7mq2x9d44"}
    assert site.seen.count(path) == 3 and site.waits == [3, 10]
    assert len(site.saved) == 1 and site.saved[0] == site.keys[-1]  # each try sends the file again, under a new key
    out = capsys.readouterr()
    assert out.err.count("Trying again in") == 2 and not out.out    # stdout stays JSON for agents


def test_the_third_failure_is_the_answer(site):
    site.plan = {"/api/draft": [502, 502, 502, 502]}
    with pytest.raises(ct.SiteError) as e:
        upload(site)
    assert e.value.status == 502 and site.seen.count("/api/draft") == 3


@pytest.mark.parametrize("status", [400, 401, 409, 413, 422, 423, 429])
def test_what_the_site_refuses_is_not_tried_again(site, status):
    site.plan = {"/api/draft": [status]}
    with pytest.raises(ct.SiteError) as e:
        upload(site)
    assert e.value.status == status and site.seen.count("/api/draft") == 1 and not site.waits


def test_saved_but_the_answer_was_lost(site):
    site.plan = {"/api/draft": ["lost"]}
    assert upload(site) == {"id": "k7mq2x9d44", "review_url": site.url + "/item/k7mq2x9d44"}
    assert len(site.saved) == 1


def test_a_copy_from_before_is_still_refused(site):
    site.saved.append("from last week")
    site.plan = {"/api/upload": [502]}  # failing first doesn't make an old upload look like this one
    with pytest.raises(ct.SiteError) as e:
        upload(site)
    assert e.value.status == 409
