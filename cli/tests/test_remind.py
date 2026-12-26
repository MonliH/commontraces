"""The reminder: `commontraces remind`, and `remind on`, `remind off`, `remind status`.

Everything runs in a throwaway home with made-up sessions. Nothing here reads or
changes the real ~/.claude, ~/.codex or ~/.gemini."""
import json, os, pathlib, shlex, shutil, stat, subprocess, sys, time, urllib.request
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import commontraces as ct

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DAY = 86400
T0 = time.time()
LATER = []  # what a hook left to be done after it answered


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    """A home of its own for each test. The network is closed, and nothing is left running."""
    h = tmp_path / "home"
    h.mkdir()
    for k, v in (("HOME", h), ("USERPROFILE", h), ("XDG_CONFIG_HOME", h / ".config"), ("XDG_CACHE_HOME", h / ".cache")):
        monkeypatch.setenv(k, str(v))
    monkeypatch.setenv("COMMONTRACES_OFFLINE", "1")
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setattr(ct, "HOME", str(h))
    monkeypatch.setattr(ct, "SOURCES", {"claude-code": [str(h / ".claude" / "projects" / "**" / "*.jsonl")]})
    monkeypatch.setattr(ct, "SQLITE_SOURCES", {k: [] for k in ct.SQLITE_SOURCES})

    def no_network(*a, **k):
        raise AssertionError("the reminder asked the network")
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", no_network)
    monkeypatch.setattr(urllib.request, "urlopen", no_network)

    def no_model(*a, **k):
        raise AssertionError("the reminder loaded the privacy model")
    monkeypatch.setattr(ct, "model_spans", no_model)
    monkeypatch.setattr(ct, "model_values", no_model)
    del LATER[:]
    monkeypatch.setattr(ct, "_later", lambda fn: LATER.append(fn) or True)  # tests rate in the open, not in a fork
    return h


def session(home, name, turns=4, cwd="/home/jane/oss/tool", age=2 * 3600, at=None, pad=0, tools=1):
    """A made-up Claude Code session of `turns` requests with `tools` tool calls each, last
    changed `age` seconds before T0."""
    rows, n = [], 0

    def row(kind, message):
        rows.append({"type": kind, "sessionId": name, "uuid": str(len(rows) + 1), "cwd": cwd, "message": message})
    for i in range(turns):
        row("user", {"role": "user", "content": f"please fix test number {i} in the parser ({name})"})
        for _ in range(tools):
            n += 1
            row("assistant", {"id": f"m{n}", "model": "claude-x", "role": "assistant",
                              "content": [{"type": "text", "text": "Looking at it."},
                                          {"type": "tool_use", "id": f"t{n}", "name": "Bash", "input": {"command": "pytest -q"}}]})
            row("user", {"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"t{n}",
                                                      "content": "1 passed" + " ok" * pad}]})
        n += 1
        row("assistant", {"id": f"m{n}", "model": "claude-x", "role": "assistant",
                          "content": [{"type": "text", "text": "Fixed, the test passes now."}]})
    d = home / ".claude" / "projects" / "-home-jane-oss-tool"
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{name}.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    t = (T0 if at is None else at) - age
    os.utime(p, (t, t))
    return str(p)


def state(home):
    return json.loads((home / ".cache" / "commontraces" / "remind.json").read_text())


def line(now=T0):
    return ct.remind_line(now)[0]


def cli(capsys, *args):
    capsys.readouterr()
    code = ct.main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


# --- when a line shows ---------------------------------------------------------

def test_nothing_to_say(home):
    assert ct.remind_line(T0) == ("", [])
    session(home, "two-requests", turns=2)                     # too short to matter
    session(home, "one-long-request", turns=1, tools=12)       # however many tool calls it took
    session(home, "still-going", age=45 * 60)                  # changed within the hour
    session(home, "long-ago", age=20 * DAY)                    # not news
    assert line() == ""
    assert not LATER  # all read on the spot, nothing left for later


def test_counts_what_is_worth_sharing(home):
    session(home, "a")
    assert line() == ("commontraces: you have 1 finished session to share. Run `commontraces` to see it, "
                      "or `commontraces remind off` to stop these notes.")
    session(home, "b", at=T0 + 2 * DAY)
    session(home, "c", at=T0 + 2 * DAY)
    session(home, "at-work", cwd="/home/jane/acme-internal/api", at=T0 + 2 * DAY)  # counts like any other: nothing rates a session
    said = line(T0 + 2 * DAY)
    assert said.startswith("commontraces: you have 3 finished sessions to share. Run `commontraces` to see them,")
    assert "\n" not in said and len(said) < 160


def test_folder_settings_apply(home):
    work = session(home, "w", cwd="/home/jane/side/api")
    ct.save_config({"exclude": ["/home/jane/side"]})
    assert line() == ""
    assert "ok" not in state(home)["seen"][work]  # an excluded session isn't even read
    ct.save_config({})
    assert "1 finished session" in line(T0 + 3600)  # allowed again: now it's read, and counted
    session(home, "elsewhere", cwd="/home/jane/play/x", at=T0 + 2 * DAY)
    ct.save_config({"include": ["/home/jane/oss"]})
    assert line(T0 + 2 * DAY) == ""


def test_an_uploaded_session_is_not_brought_up(home, monkeypatch):
    a = session(home, "a")
    monkeypatch.setattr(ct, "upload_draft", lambda *x, **k: {"id": 7, "review_url": "u"})
    res = ct.upload_one("http://127.0.0.1:9", "tok", a, title="fix the parser tests", yes=True, interactive=False,
                        out=lambda *x: None)
    assert res["uploaded"] and list(state(home)["uploaded"]) == [a]
    assert line() == ""
    session(home, "b")
    assert "have 1 finished session to share" in line(T0 + 3600)


def test_once_a_day_then_less_often(home):
    session(home, "s0")
    assert line(T0)
    session(home, "s1", at=T0 + 3600, age=40 * 60)
    assert line(T0 + 3600) == ""                               # one line a day at most
    assert "have 1 finished session to share" in line(T0 + DAY + 60)   # the next day, and only the new one
    session(home, "s2", at=T0 + 3 * DAY)
    assert line(T0 + 3 * DAY) == ""                            # ignored once: three days this time
    assert line(T0 + 4 * DAY + 120)
    session(home, "s3", at=T0 + 10 * DAY)
    assert line(T0 + 11 * DAY) == ""                           # then seven
    assert line(T0 + 11 * DAY + 180)
    session(home, "s4", at=T0 + 40 * DAY)
    assert line(T0 + 41 * DAY) == ""                           # then thirty
    assert line(T0 + 41 * DAY + 240)
    session(home, "s5", at=T0 + 70 * DAY)
    assert line(T0 + 71 * DAY) == "" and state(home)["ignored"] == 5  # and it stays at thirty
    ct.remind_uploaded(session(home, "shared", at=T0 + 70 * DAY))     # you shared something: back to one a day
    assert state(home)["ignored"] == 0
    assert "have 1 finished session to share" in line(T0 + 71 * DAY + 60)
    session(home, "s6", at=T0 + 72 * DAY)
    assert line(T0 + 72 * DAY + 120)


def test_each_session_once(home):
    a = session(home, "a")
    assert line(T0)
    assert line(T0 + 2 * DAY) == ""         # nothing new: silence, however long it's been
    session(home, "a", turns=6, at=T0 + 4 * DAY)  # the same session, picked up again and finished again
    assert line(T0 + 4 * DAY) == ""
    assert list(state(home)["told"]) == [a]
    session(home, "b", at=T0 + 6 * DAY)
    assert "have 1 finished session to share" in line(T0 + 6 * DAY)


def test_two_agents_starting_together_get_one_line(home):
    pytest.importorskip("fcntl")
    session(home, "a")
    first = ct._remind_lock(False)  # one hook is in the middle of its look
    assert ct.remind_line(T0) == ("", [])
    first.close()
    assert line(T0)


# --- staying out of the way ----------------------------------------------------

def test_a_cold_start_does_a_little_now_and_the_rest_later(home, monkeypatch, capsys):
    a, b = session(home, "a"), session(home, "b")
    monkeypatch.setattr(ct, "REMIND_NOW", (0.3, 100))  # every session is too big to start on inside the hook
    assert cli(capsys, "remind") == (0, "", "")
    assert state(home)["seen"] == {} and len(LATER) == 1
    LATER.pop()()  # what the hook leaves for a process of its own, after it has answered
    assert all(state(home)["seen"][p]["ok"] is True for p in (a, b))
    assert "have 2 finished sessions to share" in cli(capsys, "remind")[1]
    assert not LATER


def test_out_of_time_means_next_time(home, monkeypatch):
    a = session(home, "a")
    assert "have 1 finished session to share" in line(T0)
    b = session(home, "b", at=T0 + 2 * DAY)
    session(home, "c", turns=3, at=T0 + 2 * DAY, age=3 * 3600)
    monkeypatch.setattr(ct, "REMIND_NOW", (0.3, os.path.getsize(b) - 1))  # c is small enough to rate in the hook, b isn't
    said, cold = ct.remind_line(T0 + 2 * DAY)
    assert said == "" and [p for p, _ in cold] == [b]     # it waits for b, to say it all in one line
    assert list(state(home)["told"]) == [a]
    ct.remind_catch_up(cold)
    assert "have 2 finished sessions to share" in line(T0 + 2 * DAY + 60)


def test_too_big_to_read_unasked(home, monkeypatch):
    session(home, "a")
    monkeypatch.setattr(ct, "REMIND_NOW", (-1, 1 << 20))  # the clock has already run out
    said, cold = ct.remind_line(T0)
    assert said == "" and len(cold) == 1
    monkeypatch.setattr(ct, "REMIND_LATER", (20, 100))    # and too big to read behind your back, too
    ct.remind_catch_up(cold)
    monkeypatch.setattr(ct, "REMIND_NOW", (0.3, 1 << 20))
    assert ct.remind_line(T0 + 60) == ("", [])            # left for `commontraces list` to read
    assert len(ct.sessions()) == 1
    assert "have 1 finished session to share" in line(T0 + 3600)


def test_a_session_that_never_finishes_reading_is_tried_once(home, monkeypatch, capsys):
    session(home, "fine", age=3 * 3600)
    stuck = session(home, "stuck")  # the newer of the two, so it's read first
    real, tried = ct.session_info, []

    class Killed(BaseException):
        """The agent gave up on the hook and stopped it."""

    def info(path, read=True, cache=None):
        if read and path == stuck:
            tried.append(path)
            raise Killed()
        return real(path, read=read, cache=cache)
    monkeypatch.setattr(ct, "session_info", info)
    assert cli(capsys, "remind", "--for", "codex") == (0, "", "")
    assert tried == [stuck] and state(home)["seen"][stuck]["ok"] is None
    code, out, err = cli(capsys, "remind", "--for", "codex")  # the next start: it's left alone, and the rest is counted
    assert (code, err) == (0, "") and json.loads(out) == {"systemMessage": ct.remind_words(1)} and tried == [stuck]
    # and the same when it was left for after the hook
    stuck = session(home, "stuck-later", at=T0 + 2 * DAY)
    del tried[:]
    with pytest.raises(Killed):
        ct.remind_catch_up([[stuck, 10]])
    assert tried == [stuck] and state(home)["seen"][stuck]["ok"] is None
    assert ct.remind_line(T0 + 2 * DAY) == ("", [])


def test_uses_what_a_normal_run_already_read(home, monkeypatch):
    session(home, "a"), session(home, "b"), session(home, "at-work", cwd="/home/jane/acme-internal/api")
    assert len(ct.sessions()) == 3
    cache = (home / ".cache" / "commontraces" / "sessions.json").read_bytes()
    monkeypatch.setattr(ct, "_remind_rate", lambda *a, **k: pytest.fail("read a session the cache already had"))
    assert "have 3 finished sessions to share" in line()
    # The reminder leaves the list's cache alone: the numbers in `commontraces list` come from it.
    assert (home / ".cache" / "commontraces" / "sessions.json").read_bytes() == cache


def test_a_cache_entry_from_before_turns_were_counted_is_redone(home):
    a = session(home, "a")
    ct.sessions()
    cache = ct.load_cache()
    assert cache[a]["turns"] == 4 and cache[a]["messages"] == 16
    del cache[a]["turns"]  # as an older commontraces left it
    ct.save_cache(cache)
    assert "have 1 finished session to share" in line()
    assert state(home)["seen"][a]["ok"] is True  # read by the reminder itself


def test_turns_are_what_the_person_asked():
    def msg(**m):
        return json.dumps({"type": "message", "message": m})
    text = "\n".join([json.dumps({"type": "session", "harness": "x"}),
                      msg(role="user", content="first"), msg(role="assistant", content='then I set "role": "user"'),
                      msg(role="tool", content={"role": "user"}), msg(content="second", role="user"), "{not json \"role\": \"user\""])
    assert ct._turns(text) == 2 and ct._turns("") == 0


def test_never_asks_the_network(home, tmp_path):
    """A session in a git repo counts like any other: nothing looks the repo up, here or
    anywhere else in the cli. The fixture fails the test if the network is asked."""
    for name in ("open", "closed"):
        d = tmp_path / name
        (d / ".git").mkdir(parents=True)
        (d / ".git" / "config").write_text(f'[remote "origin"]\n\turl = git@git.acme.io:acme/{name}.git\n')
        session(home, name, cwd=str(d))
    assert "have 2 finished sessions to share" in line()
    seen = state(home)["seen"]
    assert len(seen) == 2 and all(s["ok"] is True and "need" not in s for s in seen.values())


@pytest.mark.parametrize("shape,quiet", [(None, ""), ("claude-code", ""), ("codex", ""), ("antigravity", "{}\n")])
def test_any_error_prints_nothing(home, monkeypatch, capsys, shape, quiet):
    session(home, "a")
    args = ["remind"] + (["--for", shape] if shape else [])
    for boom in (RuntimeError("no"), SystemExit("Error: no"), OSError("disk"), KeyboardInterrupt()):
        def fail(*a, **k):
            raise boom
        monkeypatch.setattr(ct, "discover", fail)
        assert cli(capsys, *args) == (0, quiet, "")
    monkeypatch.undo()


def test_broken_files_do_not_break_it(home, capsys):
    session(home, "a")
    (home / ".config" / "commontraces").mkdir(parents=True)
    (home / ".config" / "commontraces" / "config.json").write_text("[1, 2")
    (home / ".cache" / "commontraces").mkdir(parents=True)
    (home / ".cache" / "commontraces" / "remind.json").write_text('{"told": 5, "next": "soon", "seen": [')
    (home / ".cache" / "commontraces" / "sessions.json").write_text('["not", "a", "cache"]')
    code, out, err = cli(capsys, "remind", "--for", "codex")
    assert (code, err) == (0, "") and "have 1 finished session to share" in json.loads(out)["systemMessage"]
    (home / ".claude" / "projects" / "-home-jane-oss-tool" / "junk.jsonl").write_bytes(b"\x00\xff{{{" * 200)
    os.utime(home / ".claude" / "projects" / "-home-jane-oss-tool" / "junk.jsonl", (T0 - 7200, T0 - 7200))
    assert cli(capsys, "remind") == (0, "", "")


# --- the three shapes ----------------------------------------------------------

def test_shapes(home, capsys):
    said = ct.remind_words(3)
    assert ct.remind_shape(said, None) == said and ct.remind_shape("", None) == ""
    for agent in ("claude-code", "codex"):
        assert json.loads(ct.remind_shape(said, agent)) == {"systemMessage": said}
        assert ct.remind_shape("", agent) == ""  # nothing at all, so the agent shows nothing
    assert json.loads(ct.remind_shape(said, "antigravity")) == {
        "injectSteps": [{"systemMessage": {"systemMessage": "", "metadata": {"user_markdown": said}}}]}
    assert ct.remind_shape("", "antigravity") == "{}"  # it wants JSON every time
    # and through the command itself, one agent after another on the same machine
    session(home, "a")
    code, out, err = cli(capsys, "remind", "--for", "claude-code")
    assert (code, err) == (0, "") and json.loads(out) == {"systemMessage": ct.remind_words(1)}
    assert cli(capsys, "remind", "--for", "codex") == (0, "", "")
    assert cli(capsys, "remind", "--for", "antigravity") == (0, "{}\n", "")
    assert cli(capsys, "remind") == (0, "", "")


# --- remind on, off, status ----------------------------------------------------

def ours(doc):
    return [h["command"] for g in doc["hooks"]["SessionStart"] for h in g["hooks"] if "remind --for" in h["command"]]


def test_claude_code_round_trip(home, capsys):
    path = home / ".claude" / "settings.json"
    path.parent.mkdir()
    before = {"model": "opus", "permissions": {"allow": ["Bash(ls:*)"]}, "env": {"NAME": "Zoë"},
              "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo pre"}]}],
                        "SessionStart": [{"matcher": "resume", "hooks": [{"type": "command", "command": "echo back"}]}]}}
    path.write_text(json.dumps(before, indent=4))
    os.chmod(path, 0o640)
    code, out, _ = cli(capsys, "remind", "on", "claude")
    assert code == 0 and out.startswith("Claude Code: on (~/.claude/settings.json)") and "Nothing is uploaded" in out
    doc = json.loads(path.read_text())
    assert doc["hooks"]["SessionStart"][:1] == before["hooks"]["SessionStart"]
    added = doc["hooks"]["SessionStart"][1]
    assert added["matcher"] == "startup" and added["hooks"][0]["type"] == "command" and added["hooks"][0]["timeout"] == 5
    assert added["hooks"][0]["command"].endswith(" remind --for claude-code")
    assert {k: v for k, v in doc.items() if k != "hooks"} == {k: v for k, v in before.items() if k != "hooks"}
    assert doc["hooks"]["PreToolUse"] == before["hooks"]["PreToolUse"] and "Zoë" in path.read_text()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640 and os.listdir(path.parent) == ["settings.json"]
    once = path.read_bytes()
    code, out, _ = cli(capsys, "remind", "on", "claude-code")
    assert code == 0 and out.startswith("Claude Code: already on") and path.read_bytes() == once
    assert cli(capsys, "remind", "status")[1].splitlines()[0] == "Claude Code: on"
    assert cli(capsys, "remind", "off")[1] == "Claude Code: off\n"
    assert json.loads(path.read_text()) == before
    assert cli(capsys, "remind", "off")[1] == "Claude Code: already off\n" and json.loads(path.read_text()) == before
    assert cli(capsys, "remind", "status")[1].splitlines()[0] == "Claude Code: off"


def test_settings_kept_as_a_link_stay_a_link(home, capsys):
    (home / "dotfiles").mkdir()
    (home / "dotfiles" / "claude.json").write_text('{"model": "opus"}')
    (home / ".claude").mkdir()
    os.symlink(home / "dotfiles" / "claude.json", home / ".claude" / "settings.json")
    cli(capsys, "remind", "on")
    assert os.path.islink(home / ".claude" / "settings.json")
    doc = json.loads((home / "dotfiles" / "claude.json").read_text())
    assert doc["model"] == "opus" and len(ours(doc)) == 1 and os.listdir(home / "dotfiles") == ["claude.json"]


def test_claude_code_without_settings_yet(home, capsys, monkeypatch):
    conf = home / "elsewhere"
    conf.mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(conf))
    assert "Claude Code: on (~/elsewhere/settings.json, a new file)" in cli(capsys, "remind", "on")[1]
    assert len(ours(json.loads((conf / "settings.json").read_text()))) == 1
    cli(capsys, "remind", "off")
    assert json.loads((conf / "settings.json").read_text()) == {}
    assert not (home / ".claude").exists()


def test_codex_goes_after_the_groups_already_there(home, capsys):
    path = home / ".codex" / "hooks.json"
    path.parent.mkdir()
    before = {"hooks": {"SessionStart": [{"matcher": "startup", "hooks": [{"type": "command", "command": "one", "timeout": 5}]},
                                         {"hooks": [{"type": "command", "command": "two"}, {"type": "command", "command": "three"}]}],
                        "Stop": [{"hooks": [{"type": "command", "command": "bye"}]}]}}
    path.write_text(json.dumps(before))
    code, out, _ = cli(capsys, "remind", "on", "codex")
    assert code == 0 and "Codex: on (~/.codex/hooks.json). Codex will ask you once to trust the new hook" in out
    doc = json.loads(path.read_text())
    # Codex knows a trusted hook by its place, so the two that were there keep theirs.
    assert doc["hooks"]["SessionStart"][:2] == before["hooks"]["SessionStart"] and doc["hooks"]["Stop"] == before["hooks"]["Stop"]
    assert len(doc["hooks"]["SessionStart"]) == 3
    assert doc["hooks"]["SessionStart"][2]["matcher"] == "startup"
    assert doc["hooks"]["SessionStart"][2]["hooks"] == [{"type": "command", "command": ours(doc)[0], "timeout": 5}]
    assert ours(doc)[0].endswith(" remind --for codex")
    once = path.read_bytes()
    out = cli(capsys, "remind", "on", "codex")[1]
    assert "Codex: already on" in out and "trust" not in out and path.read_bytes() == once
    assert cli(capsys, "remind", "off", "codex")[1] == "Codex: off\n"
    assert json.loads(path.read_text()) == before
    # A hook you added after ours moves up a place when ours goes, and Codex will want to see it again.
    cli(capsys, "remind", "on", "codex")
    doc = json.loads(path.read_text())
    doc["hooks"]["SessionStart"].append({"hooks": [{"type": "command", "command": "four"}]})
    path.write_text(json.dumps(doc))
    assert "Codex may ask you again to trust the hooks that came after it" in cli(capsys, "remind", "off", "codex")[1]
    assert [g["hooks"][0]["command"] for g in json.loads(path.read_text())["hooks"]["SessionStart"]] == ["one", "two", "four"]


def test_codex_home_and_a_first_hooks_file(home, capsys, monkeypatch):
    conf = home / "cx"
    conf.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(conf))
    assert "Codex: on (~/cx/hooks.json, a new file)" in cli(capsys, "remind", "on", "codex")[1]
    assert len(ours(json.loads((conf / "hooks.json").read_text()))) == 1
    assert cli(capsys, "remind", "off", "codex")[1] == "Codex: off\n"
    assert os.listdir(conf) == []  # the file held nothing but our hook, so it goes too


def test_codex_hooks_kept_in_config_toml(home, capsys):
    conf = home / ".codex"
    conf.mkdir()
    toml = 'model = "gpt"\n\n[[hooks.SessionStart]]\nmatcher = "startup"\n\n[[hooks.SessionStart.hooks]]\ntype = "command"\ncommand = "one"\n'
    (conf / "config.toml").write_text(toml)
    code, out, _ = cli(capsys, "remind", "on", "codex")
    # A hooks.json beside hooks in config.toml makes Codex warn at every start, so it's left to you.
    assert code == 1 and "Codex: your hooks are in config.toml, which commontraces doesn't edit" in out
    assert "[[hooks.SessionStart.hooks]]" in out and "remind --for codex" in out and "timeout = 5" in out
    assert os.listdir(conf) == ["config.toml"] and (conf / "config.toml").read_text() == toml
    command = next(l for l in out.splitlines() if l.startswith("command = "))
    (conf / "config.toml").write_text(toml + "\n[[hooks.SessionStart]]\n[[hooks.SessionStart.hooks]]\n" + command + "\n")
    assert cli(capsys, "remind", "status")[1].splitlines()[1] == "Codex: on (in config.toml)"
    assert "Codex: left alone. The hook is in config.toml" in cli(capsys, "remind", "off", "codex")[1]
    assert "remind --for codex" in (conf / "config.toml").read_text()


def test_antigravity_round_trip(home, capsys):
    conf = home / ".gemini" / "config"
    conf.mkdir(parents=True)
    path = conf / "hooks.json"
    assert "Antigravity: on (~/.gemini/config/hooks.json, a new file)" in cli(capsys, "remind", "on", "antigravity")[1]
    doc = json.loads(path.read_text())
    assert list(doc) == ["commontraces"] and list(doc["commontraces"]) == ["SessionStart"]
    (hook,) = doc["commontraces"]["SessionStart"]
    assert hook["type"] == "command" and hook["timeout"] == 5 and hook["command"].endswith(" remind --for antigravity")
    assert os.path.isabs(hook["command"].split(" || ")[1].split()[0])  # its hooks don't get a login shell's PATH
    assert "Antigravity: already on" in cli(capsys, "remind", "on", "agy")[1]
    assert cli(capsys, "remind", "off", "antigravity")[1] == "Antigravity: off\n" and not path.exists()
    before = {"lint": {"PostToolUse": [{"type": "command", "command": "lint"}], "SessionStart": [{"type": "command", "command": "hello"}]}}
    path.write_text(json.dumps(before))
    cli(capsys, "remind", "on")
    assert json.loads(path.read_text()) == dict(before, commontraces=doc["commontraces"])
    cli(capsys, "remind", "off")
    assert json.loads(path.read_text()) == before


def test_there_is_no_setup_command(capsys):
    # An agent gets every step from the prompt on the site and /skill.md, so nothing has to be
    # installed into it first, and nothing the cli prints sends people to a `setup`.
    with pytest.raises(SystemExit):
        ct.main(["setup"])
    assert "invalid choice" in capsys.readouterr().err
    assert "commontraces setup" not in pathlib.Path(ct.__file__).read_text(encoding="utf-8")


def test_only_agents_on_this_machine(home, capsys):
    code, out, _ = cli(capsys, "remind", "on")
    assert code == 1 and out == "Nothing was changed.\n" and os.listdir(home) == []
    (home / ".claude").mkdir()
    code, out, _ = cli(capsys, "remind", "on")
    assert code == 0 and "Claude Code: on" in out and "Codex" not in out and "Antigravity" not in out
    assert sorted(os.listdir(home)) == [".claude"]
    code, out, _ = cli(capsys, "remind", "on", "codex")
    assert code == 1 and out == "Codex: not on this machine\nNothing was changed.\n" and sorted(os.listdir(home)) == [".claude"]
    assert cli(capsys, "remind", "status")[1] == ("Claude Code: on\nCodex: not on this machine\nAntigravity: not on this machine\n"
                                                  "There's no reminder for opencode or pi yet.\n")
    with pytest.raises(SystemExit) as e:
        ct.main(["remind", "on", "opencode"])
    assert "no reminder for opencode" in str(e.value)


def test_a_settings_file_it_cannot_read_is_left_alone(home, capsys):
    for folder, name, text in ((".claude", "settings.json", '{"model": "opus",}'), (".codex", "hooks.json", '{"hooks": []}'),
                               (".gemini/config", "hooks.json", '["a list"]')):
        (home / folder).mkdir(parents=True)
        (home / folder / name).write_text(text)
    code, out, _ = cli(capsys, "remind", "on")
    assert code == 1 and out.count("left alone") == 3 and "Nothing was changed." in out
    assert (home / ".claude" / "settings.json").read_text() == '{"model": "opus",}'
    assert (home / ".codex" / "hooks.json").read_text() == '{"hooks": []}'
    assert (home / ".gemini" / "config" / "hooks.json").read_text() == '["a list"]'
    assert [f for d, _, fs in os.walk(home) for f in fs if f.endswith(".tmp")] == []


def test_status_says_when_the_next_line_can_come(home, capsys):
    (home / ".claude").mkdir()
    session(home, "a")
    assert ct.remind_line(time.time())[0]
    out = cli(capsys, "remind", "status")[1]
    assert "The last line was just now. The next one can come in 23h, if there's something new to share." in out


# --- the real thing: the installed command, run by a shell, in a throwaway home ---

def run_hook(home, command):
    env = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_CONFIG_DIR", "CODEX_HOME")}
    env.update(HOME=str(home), USERPROFILE=str(home), XDG_CONFIG_HOME=str(home / ".config"),
               XDG_CACHE_HOME=str(home / ".cache"), COMMONTRACES_OFFLINE="1", PATH=os.path.dirname(sys.executable) + os.pathsep + "/usr/bin:/bin")
    return subprocess.run(["sh", "-c", command], capture_output=True, text=True, env=env, timeout=60, cwd=str(home),
                          stdin=subprocess.DEVNULL)


@pytest.mark.skipif(os.name == "nt", reason="the hook's command is written for sh")
def test_the_installed_command_end_to_end(home, capsys, monkeypatch):
    import shutil
    which = shutil.which  # a commontraces installed on this machine isn't the code under test
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None if name == "commontraces" else which(name, *a, **k))
    (home / ".claude").mkdir()
    cli(capsys, "remind", "on")
    command = ours(json.loads((home / ".claude" / "settings.json").read_text()))[0]
    assert sys.executable in command and os.path.join(HERE, "commontraces.py") in command
    session(home, "small")
    big = session(home, "big", pad=400_000)  # over a megabyte: too much for the hook, so it's rated afterwards
    assert os.path.getsize(big) > ct.REMIND_NOW[1]
    began = time.time()
    p = run_hook(home, command)
    # One is rated and one isn't yet, so it waits and says nothing, to say it all in one line.
    assert (p.returncode, p.stdout, p.stderr) == (0, "", "") and time.time() - began < 5
    assert state(home)["told"] == {}
    for _ in range(100):  # the process the hook left behind rates the big one
        if (state(home)["seen"].get(big) or {}).get("ok"):
            break
        time.sleep(0.1)
    assert state(home)["seen"][big]["ok"] is True
    p = run_hook(home, command)
    assert (p.returncode, p.stderr) == (0, "") and json.loads(p.stdout) == {"systemMessage": ct.remind_words(2)}
    p = run_hook(home, command)
    assert (p.returncode, p.stdout, p.stderr) == (0, "", "")
    # If commontraces is removed and the hook is left behind, it does nothing instead of failing.
    gone = command.replace(os.path.join(HERE, "commontraces.py"), str(home / "gone.py"))
    p = run_hook(home, gone)
    assert (p.returncode, p.stdout, p.stderr) == (0, "", "")


@pytest.mark.skipif(os.name == "nt", reason="the hook's command is written for sh")
def test_the_command_uses_the_installed_program(home, monkeypatch):
    exe = home / "bin dir" / "commontraces"
    exe.parent.mkdir()
    exe.write_text("#!/bin/sh\necho ran \"$@\"\n")
    os.chmod(exe, 0o755)
    monkeypatch.setenv("PATH", str(exe.parent) + os.pathsep + os.environ["PATH"])
    command = ct._remind_command("codex")
    assert command.count(str(exe)) == 2  # once to see it's still there, once to run it
    assert run_hook(home, command).stdout == "ran remind --for codex\n"
    os.unlink(exe)
    p = run_hook(home, command)
    assert (p.returncode, p.stdout, p.stderr) == (0, "", "")


def test_the_command_on_windows_survives_git_bash(monkeypatch):
    """Claude Code runs hooks in Git Bash there, and sh reads a bare backslash as an escape."""
    monkeypatch.setattr(shutil, "which", lambda name: None)
    for exe in ("C:\\Python\\python.exe", "C:\\Program Files\\Python\\python.exe"):
        with monkeypatch.context() as m:
            m.setattr(sys, "executable", exe)
            m.setattr(os, "name", "nt")
            command = ct._remind_command("claude-code")
        words = shlex.split(command)
        assert words[0] == exe.replace("\\", "/") and words[2:] == ["remind", "--for", "claude-code"]
        assert "\\" not in command


def test_a_cache_it_cannot_write_is_not_an_error(home):
    (home / "file").write_text("not a folder")
    env = dict(os.environ, HOME=str(home), XDG_CACHE_HOME=str(home / "file" / "cache"), XDG_CONFIG_HOME=str(home / ".config"),
               COMMONTRACES_OFFLINE="1")
    for shape, quiet in (("claude-code", ""), ("antigravity", "{}\n")):
        p = subprocess.run([sys.executable, os.path.join(HERE, "commontraces.py"), "remind", "--for", shape],
                           capture_output=True, text=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
        assert (p.returncode, p.stdout, p.stderr) == (0, quiet, "")


# --- automatic drafts: `commontraces auto on` --------------------------------------

SPAWNED = []  # the processes a hook would have started


@pytest.fixture
def auto(home, monkeypatch):
    """Logged in with automatic drafts on. Nothing is really started or sent."""
    del SPAWNED[:]
    monkeypatch.setattr(ct, "_spawn", lambda args: SPAWNED.append(args) or True)
    ct.save_config({"site": "https://ct.example", "token": "ct_test", "auto": {"since": 1, "hooks": []}})
    return home


def test_auto_on_takes_a_login_and_a_yes(home, capsys):
    (home / ".claude").mkdir()
    with pytest.raises(SystemExit) as e:
        ct.main(["auto", "on", "--yes"])
    assert "Log in first" in str(e.value)
    ct.save_config({"site": "https://ct.example", "token": "ct_test"})
    with pytest.raises(SystemExit) as e:   # an agent, or a script: it has to be told the user said yes
        ct.main(["auto", "on"])
    assert "Pass --yes" in str(e.value) and "auto" not in ct.load_config()
    assert "Automatic drafts: off" in cli(capsys, "auto")[1]
    code, out, _ = cli(capsys, "auto", "on", "--yes")
    assert code == 0 and "Claude Code: on" in out and "Automatic drafts: on" in out
    assert "Nothing is published" in out and "deleted after 7 days" in out and "The privacy model isn't installed" in out
    assert "Claude Code, Codex or Antigravity" in out and "up to five finished sessions from the last two weeks" in out and "pauses it" in out
    assert "Nothing is uploaded until you do that yourself" not in out   # the reminder's own closing words don't apply
    assert ct.load_config()["auto"]["hooks"] == ["claude-code"]
    assert cli(capsys, "auto", "status")[1] == "Automatic drafts: on\nYour drafts: https://ct.example/account#drafts\n"
    cli(capsys, "remind", "off")     # the hook taken out from under it: status says nothing is being uploaded
    assert "no agent has its hook any more" in cli(capsys, "auto", "status")[1]
    cli(capsys, "auto", "on", "--yes")
    assert ct.load_config()["auto"]["hooks"] == ["claude-code"] and "no agent has its hook" not in cli(capsys, "auto", "status")[1]
    # off takes out the hook it added
    out = cli(capsys, "auto", "off")[1]
    assert "Automatic drafts: off" in out and "Claude Code: off" in out and "auto" not in ct.load_config()
    assert cli(capsys, "remind", "status")[1].splitlines()[0] == "Claude Code: off"
    # a reminder that was on before stays on afterwards
    cli(capsys, "remind", "on")
    cli(capsys, "auto", "on", "-y")
    assert ct.load_config()["auto"]["hooks"] == []
    assert "stays on" in cli(capsys, "auto", "off")[1]
    assert cli(capsys, "remind", "status")[1].splitlines()[0] == "Claude Code: on"
    assert cli(capsys, "auto", "off")[1] == "Automatic drafts were off already.\n"


def test_with_auto_on_the_hook_queues_the_finished_sessions_and_asks_nobody(auto, capsys):
    a, b = session(auto, "one"), session(auto, "two")
    session(auto, "short", turns=2)
    session(auto, "still-going", age=20 * 60)
    ct.save_config(dict(ct.load_config(), exclude=["/home/jane/acme-internal"]))
    session(auto, "at-work", cwd="/home/jane/acme-internal/api")          # a folder you excluded is never queued
    assert cli(capsys, "remind", "--for", "claude-code") == (0, "", "")   # no line asking: the uploader is started
    assert SPAWNED == [["auto", "run"]] and sorted(state(auto)["auto"]["queue"]) == sorted([a, b])
    # with it off, the same sessions get the reminder's line, and nothing is started
    del SPAWNED[:]
    ct.save_config({"site": "https://ct.example", "token": "ct_test", "exclude": ["/home/jane/acme-internal"]})
    (auto / ".cache" / "commontraces" / "remind.json").unlink()
    assert "you have 2 finished sessions to share" in cli(capsys, "remind")[1] and SPAWNED == []
    # and turning it on after that line still queues them: being mentioned once isn't a no
    ct.save_config({"site": "https://ct.example", "token": "ct_test", "auto": {"since": 1, "hooks": []},
                    "exclude": ["/home/jane/acme-internal"]})
    doc = state(auto)
    doc["next"] = 0
    (auto / ".cache" / "commontraces" / "remind.json").write_text(json.dumps(doc))
    assert cli(capsys, "remind") == (0, "", "") and sorted(state(auto)["auto"]["queue"]) == sorted([a, b]) and SPAWNED == [["auto", "run"]]


def test_the_uploader_takes_a_few_at_a_run_and_says_so_once_a_day(auto, capsys, monkeypatch):
    paths = [session(auto, f"s{i}", age=(2 + i) * 3600) for i in range(7)]
    assert line() == "" and len(state(auto)["auto"]["queue"]) == 7
    done = []

    def one(path):   # the check sees something in the third after a full look, and the rest upload
        done.append(path)
        return {"stopped": "lines [3] still look like secrets"} if path == paths[2] else {"uploaded": True, "id": 100 + len(done)}
    monkeypatch.setattr(ct, "_auto_one", one)
    os.utime(paths[0], None)   # picked up again a moment ago: it waits, and isn't given up on
    assert ct.auto_run() == 0 and done == paths[1:5] and paths[0] not in state(auto)["auto"]["tried"]
    del done[:]
    os.utime(paths[0], (T0 - 2 * 3600, T0 - 2 * 3600))
    doc = state(auto)
    doc["auto"].update(queue=list(paths), tried={}, news=[])
    (auto / ".cache" / "commontraces" / "remind.json").write_text(json.dumps(doc))
    assert ct.auto_run() == 0
    au = state(auto)["auto"]
    assert done == paths[:5] and len(au["news"]) == 4 and sorted(au["tried"]) == sorted(paths[:5]) and au["queue"] == paths[5:]
    # the next start says what happened, with where to read them, and starts the uploader for the rest
    said = line(T0 + 3600)
    assert said == ("commontraces: 4 finished sessions were cleaned and uploaded as private drafts. Only you can see them "
                    "until you publish them: https://ct.example/account#drafts (`commontraces auto off` stops this).")
    assert ct._AUTO_GO and state(auto)["auto"]["queue"] == paths[5:]   # the one that was left isn't queued again
    ct.auto_run()
    assert done == paths[:5] + paths[5:] and line(T0 + 2 * 3600) == ""   # two more drafts, but a line showed today
    assert "2 finished sessions were cleaned" in line(T0 + DAY + 3 * 3600)
    assert line(T0 + 2 * DAY) == ""   # nothing new, nothing said


def test_the_uploader_stops_when_the_site_says_drafts_go_unread(auto, monkeypatch):
    paths = [session(auto, f"s{i}", age=(2 + i) * 3600) for i in range(3)]
    line()
    asked = []
    why = "20 drafts are waiting for you at https://ct.example/user/jane, so automatic uploads are paused. Publish or delete some and they start again."
    monkeypatch.setattr(ct, "_auto_one", lambda p: asked.append(p) or {"error": why, "status": 423})
    ct.auto_run()
    au = state(auto)["auto"]
    assert asked == paths[:1] and au["queue"] == paths and au["tried"] == {} and au["paused"] == why   # the first no is enough
    assert line(T0 + 3600) == "commontraces: " + why and not ct._AUTO_GO    # said once, and nothing is started for a day
    assert line(T0 + 7200) == "" and not ct._AUTO_GO
    # a day later it tries again, and when the site takes one the stop is forgotten
    assert line(T0 + DAY + 7200) == "" and ct._AUTO_GO
    monkeypatch.setattr(ct, "_auto_one", lambda p: {"uploaded": True, "id": 5})
    ct.auto_run()
    assert state(auto)["auto"]["paused"] == "" and len(state(auto)["auto"]["news"]) == 3
    # the network being down isn't a reason to give a session up
    extra = session(auto, "later", at=T0 + 3 * DAY)
    assert line(T0 + 3 * DAY)
    monkeypatch.setattr(ct, "_auto_one", lambda p: {"error": "couldn't reach the site", "status": 0})
    ct.auto_run()
    au = state(auto)["auto"]
    assert au["queue"] == [extra] and extra not in au["tried"] and au["paused"] == ""


def test_an_unwatched_upload_is_a_draft_and_is_never_published(home, monkeypatch):
    sent = []
    monkeypatch.setattr(ct, "upload_draft", lambda *x, **k: sent.append(k) or {"id": 9, "review_url": "u"})
    monkeypatch.setattr(ct, "publish_draft", lambda *a, **k: pytest.fail("an automatic upload was published"))
    fine, work = session(home, "fine"), session(home, "work", cwd="/home/jane/acme-internal/api")
    for path in (fine, work):   # what a folder is called decides nothing: `exclude` is how a folder is kept out
        res = ct.upload_one("http://127.0.0.1:9", "tok", path, yes=True, interactive=False, out=lambda *x: None, auto=True)
        assert res["uploaded"] and sent[-1] == {"anonymous": False, "auto": True} and "url" not in res
    assert res["title"].startswith("please fix test number 0")   # nobody was there to name it: its first request does
    ct.save_config({"exclude": ["/home/jane/acme-internal"]})
    res = ct.upload_one("http://127.0.0.1:9", "tok", work, yes=True, interactive=False, out=lambda *x: None, auto=True)
    assert not res["uploaded"] and "excluded" in res["stopped"] and len(sent) == 2


# --- the cli keeps itself current ---------------------------------------------------

@pytest.fixture
def copy(home, monkeypatch, tmp_path):
    """A copy of the cli in a folder of its own, standing in for an installed one, and a
    site that serves a newer version."""
    import hashlib
    here = tmp_path / "installed"
    here.mkdir()
    mine = here / "commontraces.py"
    mine.write_text(open(ct.__file__, encoding="utf-8").read())
    newer = open(ct.__file__, encoding="utf-8").read().replace(f'__version__ = "{ct.__version__}"', '__version__ = "99.0.1"')
    site = {"version": "99.0.1", "body": newer.encode(), "asked": []}
    site["sha256"] = hashlib.sha256(site["body"]).hexdigest()

    class Reply:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return site["body"]
    monkeypatch.setattr(ct, "__file__", str(mine))
    monkeypatch.setattr(ct, "call", lambda s, m, path, *a, **k: site["asked"].append(path) or {"version": site["version"], "sha256": site["sha256"]})
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=0: Reply())
    monkeypatch.delenv("COMMONTRACES_NO_UPDATE")
    del SPAWNED[:]
    monkeypatch.setattr(ct, "_spawn", lambda args: SPAWNED.append(args) or True)
    return mine, site


def test_the_cli_replaces_itself_with_a_newer_one(copy, capsys):
    mine, site = copy
    # installed as a module, Python has a compiled copy of it, which it would go on trusting
    # if the new file had the same size and second of change. It's cleared with the update.
    (mine.parent / "__pycache__").mkdir()
    for name in ("commontraces.cpython-312.pyc", "commontraces.cpython-39.pyc", "another.cpython-312.pyc"):
        (mine.parent / "__pycache__" / name).write_bytes(b"compiled from the old one")
    res = ct.update_now("https://ct.example")
    assert res == {"from": ct.__version__, "to": "99.0.1", "updated": True} and site["asked"] == ["/api/cli"]
    assert os.listdir(mine.parent / "__pycache__") == ["another.cpython-312.pyc"]
    (mine.parent / "__pycache__" / "another.cpython-312.pyc").unlink()
    (mine.parent / "__pycache__").rmdir()
    assert '__version__ = "99.0.1"' in mine.read_text() and os.listdir(mine.parent) == ["commontraces.py"]   # nothing left beside it
    out = subprocess.run([sys.executable, str(mine), "--version"], capture_output=True, text=True).stdout
    assert out == "commontraces 99.0.1\n"
    # the next command says so, once
    assert ct.update_said() == f"commontraces updated itself from {ct.__version__} to 99.0.1. `commontraces update off` stops that."
    assert ct.update_said() == ""


def test_it_keeps_the_copy_it_has_unless_the_new_one_is_right(copy, monkeypatch):
    mine, site = copy
    before = mine.read_text()
    site["version"] = ct.__version__                      # nothing newer
    assert ct.update_now("https://ct.example")["updated"] is False and mine.read_text() == before
    site["version"] = "99.0.1"
    good = site["body"]
    site["body"] = good + b"\n# changed on the way\n"     # not the file the site said it serves
    res = ct.update_now("https://ct.example")
    assert not res["updated"] and "isn't the file the site said" in res["why"] and mine.read_text() == before
    site["body"] = b"import nothing_like_this\n"          # it doesn't run here
    site["sha256"] = __import__("hashlib").sha256(site["body"]).hexdigest()
    res = ct.update_now("https://ct.example")
    assert not res["updated"] and "doesn't run under this Python" in res["why"] and mine.read_text() == before
    assert os.listdir(mine.parent) == ["commontraces.py"]
    # only from an https site, or this machine
    assert "isn't an https address" in ct.update_now("http://ct.example")["why"]


def test_when_it_does_not_update_itself(copy, monkeypatch, capsys):
    mine, site = copy
    assert ct.update_blocked() == ""
    monkeypatch.setenv("COMMONTRACES_NO_UPDATE", "1")
    assert "COMMONTRACES_NO_UPDATE" in ct.update_blocked()
    monkeypatch.delenv("COMMONTRACES_NO_UPDATE")
    (mine.parent / ".git").mkdir()                        # someone's checkout isn't ours to rewrite
    assert "git checkout" in ct.update_blocked()
    (mine.parent / ".git").rmdir()
    os.chmod(mine, 0o444)
    os.chmod(mine.parent, 0o555)
    try:
        if os.geteuid() != 0:
            assert "isn't yours to change" in ct.update_blocked()
    finally:
        os.chmod(mine.parent, 0o755)
        os.chmod(mine, 0o644)
    # `update off` stops the daily check, and nothing is asked of the site; `update` by hand still works
    assert "no longer updates itself" in cli(capsys, "update", "off")[1] and ct.load_config()["update"] is False
    ct.update_later()
    assert SPAWNED == [] and "turned off" in ct.update_blocked()
    assert "It doesn't update itself: it's turned off" in cli(capsys, "update", "status")[1]
    code, out, _ = cli(capsys, "update")
    assert code == 0 and out == f"Updated commontraces from {ct.__version__} to 99.0.1.\n"
    assert "updates itself again" in cli(capsys, "update", "on")[1] and "update" not in ct.load_config()


def test_the_check_runs_once_a_day_in_a_process_of_its_own(copy, capsys, monkeypatch):
    ct.update_later()
    ct.update_later()
    assert SPAWNED == [["update", "--quiet"]]              # once: the time is noted before it's started
    notes = ct._update_file()
    doc = json.loads(notes.read_text())
    doc["checked"] -= 2 * DAY
    notes.write_text(json.dumps(doc))
    ct.save_config({"site": "https://ct.example", "token": "ct_test"})
    monkeypatch.setattr(ct, "remind_setup", lambda *a, **k: 0)
    assert cli(capsys, "remind", "status")[0] == 0         # any command that finishes starts it when it's due
    assert SPAWNED == [["update", "--quiet"]] * 2
    del SPAWNED[:]
    doc["checked"] -= 2 * DAY
    notes.write_text(json.dumps(doc))
    assert cli(capsys, "remind") == (0, "", "") and SPAWNED == [["update", "--quiet"]]   # and so does the hook


def test_delete_asks_the_site_and_takes_a_yes(home, capsys, monkeypatch):
    ct.save_config({"site": "https://ct.example", "token": "ct_test"})
    asked = []

    def call(site, method, path, body=None, token=None, timeout=60):
        asked.append((method, path, token))
        if path.endswith("/13/delete"):
            raise ct.SiteError(404, "no trace of yours with that number")
        return {"id": 12, "deleted": True, "was": "published"}
    monkeypatch.setattr(ct, "call", call)
    code, out, _ = cli(capsys, "delete", "12", "--json")   # an agent has to be told the user said yes
    assert code == 1 and "pass --yes" in json.loads(out)["error"] and not asked
    code, out, _ = cli(capsys, "delete", "https://ct.example/item/12", "--yes")
    assert code == 0 and out == "Deleted trace 12.\n" and asked == [("POST", "/api/item/12/delete", "ct_test")]
    code, out, _ = cli(capsys, "delete", "12", "13", "--yes", "--json")
    assert code == 1 and json.loads(out) == [{"id": 12, "deleted": True, "was": "published"},
                                            {"id": 13, "deleted": False, "error": "no trace of yours with that number"}]
    # at the keyboard it asks first, and a draft, which was never public, gets a plainer question
    asks = []
    monkeypatch.setattr(ct, "_ask", lambda q, *a: asks.append(q) or "no")
    monkeypatch.setattr(ct, "call", lambda site, method, path, *a, **k: {"drafts": [{"id": 12}]} if path == "/api/me" else call(site, method, path, *a, **k))
    del asked[:]
    assert cli(capsys, "delete", "12") == (1, "Not deleted.\n", "") and asks == ["Delete draft 12? Type yes: "]
    assert cli(capsys, "delete", "12", "14")[0] == 1 and "Copies people have downloaded stay out there" in asks[-1] and not asked



def test_a_trace_is_named_by_its_random_id_or_its_link(capsys, monkeypatch):
    """Ids are ten random letters and digits. A trace from before that has a number, and both work."""
    assert ct.trace_id("k7mq2x9d4f") == "k7mq2x9d4f" and ct.trace_id("https://ct.example/item/k7mq2x9d4f") == "k7mq2x9d4f"
    assert ct.trace_id(" https://ct.example/item/k7mq2x9d4f/ ") == "k7mq2x9d4f" and ct.trace_id("https://ct.example/item/k7mq2x9d4f#comments") == "k7mq2x9d4f"
    assert ct.trace_id("https://ct.example/item/k7mq2x9d4f.jsonl") == "k7mq2x9d4f"
    assert ct.trace_id("12") == 12 and ct.trace_id("https://ct.example/item/12") == 12
    assert ct.trace_id("not an id") is None and ct.trace_id("") is None and ct.trace_id("a/b") is None
    monkeypatch.setenv("COMMONTRACES_TOKEN", "ct_test")
    asked = []

    def call(site, method, path, body=None, token=None, **k):
        asked.append((method, path))
        if path == "/api/me":
            return {"drafts": [{"id": "k7mq2x9d4f", "anonymous": True}]}
        if path.endswith("/publish"):
            return {"id": "k7mq2x9d4f", "url": "/item/k7mq2x9d4f", "anonymous": True}
        return {"id": "k7mq2x9d4f", "deleted": True, "was": "draft"}
    monkeypatch.setattr(ct, "call", call)
    asks = []
    monkeypatch.setattr(ct, "_ask", lambda q, default="": asks.append(q) or "yes")
    code, out, _ = cli(capsys, "publish", "https://ct.example/item/k7mq2x9d4f")
    assert code == 0 and "Published anonymously: " in out and ("POST", "/api/item/k7mq2x9d4f/publish") in asked
    assert asks[0].startswith("Make draft k7mq2x9d4f public?") and "It goes up anonymously" in asks[0]
    code, out, _ = cli(capsys, "delete", "k7mq2x9d4f")
    assert code == 0 and out == "Deleted draft k7mq2x9d4f.\n" and asks[1] == "Delete draft k7mq2x9d4f? Type yes: "
    with pytest.raises(SystemExit, match="takes a draft's id or its link"):
        cli(capsys, "publish", "not/an/id")
    # an agent's publish_draft tool takes the id as text, or the number an older draft had
    assert next(t for t in ct.MCP_TOOLS if t["name"] == "publish_draft")["inputSchema"]["properties"]["id"]["type"] == "string"
