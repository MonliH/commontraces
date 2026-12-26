"""The second cleaning pass (a model on this machine), the file it leaves for a
person or their agent to check, and the commands that go with it."""
import json, os, stat, sys
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import commontraces as ct


@pytest.fixture(autouse=True)
def sandbox(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("COMMONTRACES_OFFLINE", "1")
    monkeypatch.delenv("COMMONTRACES_PII_MODEL", raising=False)
    monkeypatch.delenv("COMMONTRACES_PII_CUTOFF", raising=False)
    def nowhere(name):  # no test looks anything up on Hugging Face
        raise RuntimeError(f"couldn't look up {name} on Hugging Face (tests don't use the network)")
    monkeypatch.setattr(ct, "_hub_files", nowhere)
    ct._PLANS.clear()


def session(tmp_path, typed="Ask Maren Halvorsen at 41 Tolliver Lane, Duluth.", tool_out="Bash says Wen Oduya and Northfold Logistics"):
    """A Claude Code session with one Bash call."""
    rows = [{"type": "user", "sessionId": "s", "cwd": "/home/jane/oss/tool", "message": {"role": "user", "content": typed}},
            {"type": "assistant", "message": {"id": "m", "model": "claude-x", "role": "assistant", "content": [
                {"type": "text", "text": "Looking."}, {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}]}},
            {"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": tool_out}]}}]
    f = tmp_path / "s.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    return str(f)


def a_model(monkeypatch, tags):
    """Stand in for the model: tag every place each string appears. tags: {string: (label, score)}."""
    def spans(text):
        out = []
        for word, (label, score) in tags.items():
            at = text.find(word)
            while at >= 0:
                out.append({"start": at, "end": at + len(word), "label": label, "score": score})
                at = text.find(word, at + 1)
        return sorted(out, key=lambda s: s["start"])
    monkeypatch.setattr(ct, "model_ready", lambda: True)
    monkeypatch.setattr(ct, "find_spans", spans)


def test_the_model_runs_after_the_rules_and_says_what_it_left(tmp_path, monkeypatch):
    a_model(monkeypatch, {"Maren Halvorsen": ("private_person", 0.99),
                          'Duluth."': ("private_address", 0.97),      # the tag ran over the end of the string
                          "Bash": ("private_person", 0.95),           # a tool's name
                          "Wen Oduya": ("private_person", 0.4)})      # not sure enough
    r = ct.prepare(session(tmp_path), out=str(tmp_path / "s.cleaned.jsonl"))
    msgs = [json.loads(x)["message"] for x in open(r["path"]).read().splitlines()[1:]]
    assert msgs[0]["content"] == "Ask [PERSON_1] at 41 Tolliver Lane, [ADDRESS_1]."
    assert msgs[1]["toolCalls"][0]["function"]["name"] == "Bash" and msgs[2]["content"].startswith("Bash says Wen Oduya")
    assert r["model"]["ran"] and r["model"]["replaced"] == 2 and r["cleaned_by"] == "jonathanli/commontraces-redactor"
    assert [(u["text"], u["label"], u["score"], u["line"]) for u in r["model"]["unsure"]] == [("Wen Oduya", "PERSON", 0.4, 4)]

    review = json.load(open(r["review"]))
    assert r["review"] == str(tmp_path / "s.review.json") and stat.S_IMODE(os.stat(r["review"]).st_mode) == 0o600
    assert review["model"] == {"name": "jonathanli/commontraces-redactor", "ran": True, "replaced": 2}
    assert review["unsure"][0]["text"] == "Wen Oduya" and "under the 0.5" in review["unsure"][0]["why"]
    assert {x["placeholder"] for x in review["replaced"]} == {"[PERSON_1]", "[ADDRESS_1]"}
    assert "Maren" not in json.dumps(review) and "Duluth" not in json.dumps(review)   # what was taken out isn't written down again

    # The cleaned file is uploaded as it stands: the model isn't run again, and the upload still knows which one cleaned it.
    monkeypatch.setattr(ct, "find_spans", lambda text: pytest.fail("ran again"))
    again = ct.prepare(r["path"])
    assert again["model"] is None and again["cleaned_by"] == "jonathanli/commontraces-redactor" and again["review"] == r["review"]


def test_without_the_model_it_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(ct, "model_ready", lambda: False)
    r = ct.prepare(session(tmp_path), out=str(tmp_path / "s.cleaned.jsonl"))
    assert r["model"]["ran"] is False and "commontraces model install" in r["model"]["why"] and r["cleaned_by"] is None
    assert json.load(open(r["review"]))["model"]["ran"] is False
    with pytest.raises(SystemExit, match="couldn't run"):       # --model: it has to
        ct.prepare(session(tmp_path), True, out=str(tmp_path / "t.cleaned.jsonl"))
    monkeypatch.setattr(ct, "model_ready", lambda: pytest.fail("asked"))
    assert ct.prepare(session(tmp_path), False, out=str(tmp_path / "u.cleaned.jsonl"))["model"]["ran"] is False   # --no-model


def test_redact_takes_text_out_of_a_cleaned_file(tmp_path, monkeypatch, capsys):
    a_model(monkeypatch, {"Maren Halvorsen": ("private_person", 0.99)})
    r = ct.prepare(session(tmp_path), out=str(tmp_path / "s.cleaned.jsonl"))
    assert ct.main(["redact", r["path"], "Wen Oduya", "Northfold Logistics", "nobody here", 'a"b', "--as", "person", "--json"]) == 0
    done = json.loads(capsys.readouterr().out)["replaced"]
    assert done["Wen Oduya"] == 1 and done["Northfold Logistics"] == 1 and done["nobody here"] == 0 and done['a"b'] == 0
    msgs = [json.loads(x)["message"] for x in open(r["path"]).read().splitlines()[1:]]
    assert msgs[2]["content"] == "Bash says [PERSON_2] and [PERSON_3]"       # numbered on from the one already there
    assert ct.prepare(r["path"])["text"].count("[PERSON_3]") == 1             # and the edit is what gets uploaded
    with pytest.raises(SystemExit):
        ct.main(["redact", session(tmp_path), "x"])                           # only a cleaned file


def test_uploads_are_written_down_on_this_machine(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ct, "model_ready", lambda: False)
    monkeypatch.setattr(ct, "upload_draft", lambda site, tok, content, title, notes="", outcome="unsure", anonymous=False:
                        {"id": 7, "review_url": f"{site}/item/7"})
    res = ct.upload_one("http://site", "tok", session(tmp_path, "please fix the build", "ok"), title="Fix the build", yes=True,
                        interactive=False, out=lambda *_: None)
    assert res["uploaded"] and res["model"] is None and "install" in res["model_skipped"]
    assert ct.main(["log", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 1 and rows[0]["draft"] == 7 and rows[0]["title"] == "Fix the build" and rows[0]["url"] == "http://site/item/7"


def test_the_model_goes_in_before_a_first_upload_and_a_python_without_pip_says_what_to_do(monkeypatch, capsys, tmp_path):
    import shutil, subprocess, sys
    ran = []

    def run(cmd, **kw):  # stands in for venv and pip: this Python makes a folder that has no pip in it
        ran.append(cmd)
        if cmd[1:3] == ["-m", "venv"]:
            py = ct.model_env() / "bin" / "python"
            py.parent.mkdir(parents=True)
            py.write_text("")
            return subprocess.CompletedProcess(cmd, 1)
        return subprocess.CompletedProcess(cmd, 1, b"", b"No module named pip")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(shutil, "which", lambda name: None)  # no uv
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(ct, "_ask", lambda *a, **k: pytest.fail("ours is installed without a question"))
    ct.offer_model()
    out = capsys.readouterr().out
    assert out.startswith("Installing the privacy model (one time, about 300 MB on disk).") and "has no pip" in out
    assert "sudo apt install python3-venv" in out and "Continuing with the pattern rules only" in out
    assert not ct.model_env().exists()  # nothing half-made is left to fail the same way next time
    ran.clear()
    ct.offer_model()  # one try: it doesn't start again at the next upload
    assert not ran and capsys.readouterr().out == ""


def test_going_without_the_model_is_remembered(monkeypatch, capsys):
    """`install.sh --no-model` runs `model skip`, and then the first upload doesn't install it either."""
    monkeypatch.setattr(ct, "model_ready", lambda: False)
    monkeypatch.setattr(ct.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(ct, "model_install", lambda say=print: (_ for _ in ()).throw(AssertionError("installed")))
    ct.save_config({"site": "https://ct.example"})
    assert ct.main(["model", "skip"]) == 0 and ct.load_config()["site"] == "https://ct.example"
    capsys.readouterr()
    ct.offer_model()
    assert capsys.readouterr().out == ""


def test_another_model_is_a_setting(monkeypatch, capsys):
    assert ct.pii_model() == ct.DEFAULT_MODEL == "jonathanli/commontraces-redactor"
    assert ct.main(["model", "use", "someone/their-model"]) == 0 and ct.pii_model() == "someone/their-model"
    monkeypatch.setenv("COMMONTRACES_PII_MODEL", "/a/folder")
    assert ct.pii_model() == "/a/folder"
    monkeypatch.delenv("COMMONTRACES_PII_MODEL")
    assert ct.main(["model", "use", "default"]) == 0 and ct.pii_model() == ct.DEFAULT_MODEL
    monkeypatch.setattr(ct, "model_here", lambda: False)
    capsys.readouterr()
    assert ct.main(["model", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"model": "jonathanli/commontraces-redactor", "installed": False, "where": None,
                                                   "kind": "onnx", "download": "300 MB", "cutoff": 0.5, "error": None}
    # a model with labels of its own still gets sensible placeholders
    assert [ct.placeholder_label(x) for x in ("private_person", "EMAIL_ADDRESS", "ip_address", "USERNAME", "ORG", "street_address",
                                               "API_KEY", "date_of_birth", "DATE", "weird thing")] == [
        "PERSON", "EMAIL", "IP", "USER", "COMPANY", "ADDRESS", "SECRET", "BIRTHDATE", "DATE", "WEIRD_THING"]


def test_the_model_process_reads_a_file_and_writes_its_tags(tmp_path, monkeypatch):
    text = "Thanks, Maren."
    monkeypatch.setenv("COMMONTRACES_PII_MODEL", "openai/privacy-filter")   # the tags below are a torch model's
    monkeypatch.setattr(ct, "_CLF", lambda part: [{"entity": "S-private_person", "index": 3, "score": 0.9, "start": 7, "end": 13}])
    (tmp_path / "in.txt").write_text(text)
    assert ct.main(["_spans", str(tmp_path / "in.txt"), str(tmp_path / "out.json")]) == 0
    assert [(text[s["start"]:s["end"]], s["label"]) for s in json.load(open(tmp_path / "out.json"))] == [("Maren", "private_person")]


def test_a_model_saved_as_onnx_is_another_kind(tmp_path, monkeypatch, capsys):
    # the default needs no looking up, and neither does the big one it replaced
    ours = ct.model_plan()
    assert ours["kind"] == "onnx" and ct.model_cutoff() == ct.ONNX_CUTOFF and ct.model_size(ours) == "300 MB"
    assert ours["file"] == "model.small.onnx" and len(ours["revision"]) == 40   # one commit of its repository, not whatever is newest
    big = ct.model_plan("openai/privacy-filter")
    assert big["kind"] == "torch" and ct.model_size(big) == "4 GB"
    # a folder: an ONNX file, a tokenizer and no torch weights
    small = tmp_path / "small"
    small.mkdir()
    for name, size in (("model.int8.onnx", 214_000_000), ("tokenizer.json", 17_000_000), ("config.json", 900)):
        with open(small / name, "wb") as f:
            f.truncate(size)
    plan = ct.model_plan(str(small))
    assert plan == {"kind": "onnx", "file": "model.int8.onnx", "bytes": 231_000_000} and ct.model_size(plan) == "400 MB"
    both = tmp_path / "both"            # torch weights beside it: read the usual way
    both.mkdir()
    for name in ("model.safetensors", "model.onnx", "tokenizer.json"):
        (both / name).write_bytes(b"x")
    assert ct.model_plan(str(both))["kind"] == "torch"
    # a repo is looked up once, with the files Hugging Face lists, and remembered on disk
    asked = []
    monkeypatch.setattr(ct, "_hub_files", lambda name: asked.append(name) or {"model.onnx": 5, "tokenizer.json": 1, "infer.py": 1})
    assert ct.model_plan("someone/a-model") == {"kind": "onnx", "file": "model.onnx", "bytes": 6}
    ct._PLANS.clear()
    assert ct.model_plan("someone/a-model")["kind"] == "onnx" and asked == ["someone/a-model"]
    # chosen, it sets what is installed, what counts as sure, and what `model` says
    assert ct.main(["model", "use", "someone/a-model", "--json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["kind"] == "onnx" and d["cutoff"] == ct.ONNX_CUTOFF and d["installed"] is False and d["download"] == "200 MB"
    env = ct.model_env() / "bin"
    env.mkdir(parents=True)
    (env / "python").write_text("")
    if os.name != "nt":
        assert ct.model_python() is None                      # a folder made for torch can't read it
        (ct.model_env() / "kinds").write_text("onnx torch")
        assert ct.model_python() == str(env / "python")
    # a repo that can't be looked up says why, and cleaning goes on with the rules
    ct._PLANS.clear()
    def offline(name):
        raise RuntimeError(f"couldn't look up {name} on Hugging Face (offline)")
    monkeypatch.setattr(ct, "_hub_files", offline)
    monkeypatch.setenv("COMMONTRACES_PII_MODEL", "someone/unseen")
    assert not ct.model_ready() and ct.model_cutoff() == ct.MODEL_CUTOFF
    assert ct.main(["model", "--json"]) == 0
    assert "couldn't look up someone/unseen" in json.loads(capsys.readouterr().out)["error"]


def test_tags_from_an_onnx_models_tokens():
    text = "Mail Maren Halvorsen (maren@northfold.io) about order 4471."
    def at(word):
        a = text.index(word)
        return (a, a + len(word))
    #        token            chance it's private, likeliest label
    toks = [(at("Mail"), 0.01, "PERSON"), (at("Mar"), 0.97, "PERSON"), (at("en "), 0.90, "PERSON"), (at("Halvor"), 0.99, "PERSON"),
            (at("sen"), 0.30, "PERSON"), (at("maren"), 0.95, "EMAIL"), (at("@"), 0.90, "EMAIL"), (at("northfold"), 0.93, "EMAIL"),
            (at(".io"), 0.60, "EMAIL"), (at("about"), 0.02, "ID"), (at("44"), 0.35, "ID"), (at("71"), 0.10, "ID")]
    places, chance, labels = zip(*toks)
    sure = ct._onnx_tags(text, places, chance, labels, 0.5)
    # neighbours with one label are one tag; a tag takes the whole word even when its last piece scored low
    assert [(text[s["start"]:s["end"]], s["label"], s["score"]) for s in sure] == [
        ("Maren Halvorsen", "PERSON", 0.99), ("maren@northfold.io", "EMAIL", 0.95)]
    low = ct._onnx_tags(text, places, chance, labels, 0.2)
    assert [text[s["start"]:s["end"]] for s in low][-1] == "4471" and low[-1]["score"] == 0.35


def test_what_a_model_tags_and_the_cli_leaves_in(monkeypatch):
    text = "Wen Oduya at Northfold Logistics, Duluth, on 2026-03-04 via https://intra.northfold.io, senior engineer"
    tag = lambda word, label, score: {"start": text.index(word), "end": text.index(word) + len(word), "label": label, "score": score}
    spans = [tag("Wen Oduya", "PERSON", 0.9), tag("Northfold Logistics", "ORG", 0.99), tag("Duluth", "LOCATION", 0.3),
             tag("2026-03-04", "DATETIME", 0.99), tag("https://intra.northfold.io", "URL", 0.8), tag("senior engineer", "MISC", 0.99)]
    sure, unsure = ct.model_findings(text, spans, 0.5)
    assert sure == [("Wen Oduya", "PERSON")]                               # the only one replaced on the model's word
    assert [(u["text"], u["label"]) for u in unsure] == [("Northfold Logistics", "COMPANY"), ("https://intra.northfold.io", "URL")]
    assert "company" in unsure[0]["why"] and "take it out if this one is private" in unsure[0]["why"]
    assert ct.model_kept("Northfold Logistics", "COMPANY", raw="ORG") and not ct.model_kept("Northfold Logistics", "COMPANY")
    # openai/privacy-filter's own label for a link is still replaced
    assert ct.model_findings(text, [tag("https://intra.northfold.io", "private_url", 0.9)], 0.85)[0] == [("https://intra.northfold.io", "URL")]
    for raw, label in (("USERNAME", "USER"), ("GOV_ID", "GOV_ID"), ("FINANCIAL", "ACCOUNT"), ("DOB", "BIRTHDATE"), ("ID", "ID"),
                       ("IP", "IP"), ("ORG", "COMPANY"), ("PERSON", "PERSON")):
        assert ct.placeholder_label(raw) == label, raw


@pytest.mark.parametrize("name", ["events.jsonl", "api_conversation_history.json"])  # Copilot CLI's, and Cline's
def test_sessions_with_one_file_name_keep_their_own_cleaned_copies(tmp_path, monkeypatch, name):
    rows = []
    for word in ("plum", "fennel"):
        f = tmp_path / word / name
        f.parent.mkdir()
        f.write_text(json.dumps([{"role": "user", "content": f"fix the {word} parser"}, {"role": "assistant", "content": "Done."}]))
        r = ct.prepare(str(f), False)  # the review cleans them all first, and uploads the copies after
        rows.append({"path": str(f), "cleaned": r["path"], "title": r["suggested_title"], "messages": 2})
        assert ct.prepare(str(f), False)["path"] == r["path"]  # cleaned again, it's the same file
    sent = []
    monkeypatch.setattr(ct, "upload_draft", lambda site, tok, text, title, *a, **k:
                        sent.append((title, text)) or {"id": len(sent), "review_url": "https://ct.example"})
    ct.upload_batch("https://ct.example", "token", rows, interactive=False, yes=True, model=False, say=lambda *_: None)
    assert [title for title, _ in sent] == ["fix the plum parser", "fix the fennel parser"]
    assert all(title in text for title, text in sent)
