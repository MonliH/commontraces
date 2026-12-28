"""Identity-seeded redaction: local OS username, full name and git config are
redacted case-insensitively, including inside filenames, domains and subdomains."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import commontraces as ct

_REAL_LOCAL_IDENTITY = ct.local_identity


def _trace(text: str, tool_name: str = "Bash") -> str:
    return ct.to_sts("claude-code", "claude-x", [
        {"role": "user", "content": text},
        {"role": "assistant", "content": "ok",
         "toolCalls": [{"id": "call_1", "function": {"name": tool_name, "arguments": json.dumps({"cmd": text})}}]},
        {"role": "tool", "content": text, "toolCallId": "call_1"},
    ])


def test_identity_redacts_filenames_domains_and_reuses_user_placeholder():
    sts = _trace(
        "path /Users/jdoe42/app, site https://jdoe42.github.io, preview app.jdoe42.example.site, "
        "file jdoe42_notes.txt, repo jdoe42--demo, upper JDOE42, "
        "domain https://api.janedoe.dev, full Jane Doe and jane_doe_cv.pdf and jane-doe.org"
    )
    red = ct.Redactor()
    out = red.apply_structured(sts)
    out = red.apply_identity(out, [("jdoe42", "USER"), ("Jane Doe", "PERSON"), ("janedoe", "USER")])
    for leaked in ("jdoe42", "JDOE42", "janedoe", "Jane Doe", "jane_doe", "jane-doe"):
        assert leaked not in out
    # /Users/jdoe42 and jdoe42.github.io share the same [USER_1] placeholder
    assert "/Users/[USER_1]/app" in out
    assert "https://[USER_1].github.io" in out
    assert "app.[USER_1].example.site" in out
    assert "[USER_1]_notes.txt" in out
    assert "[USER_1]--demo" in out
    assert "https://api.[USER_2].dev" in out
    assert "[PERSON_1]_cv.pdf" in out
    assert "[PERSON_1].org" in out
    for line in out.splitlines():
        json.loads(line)


def test_identity_respects_unicode_boundaries_tool_names_placeholders_and_blobs():
    blob = "A" * 520 + "maren" + "B" * 520
    sts = _trace(f"camareno and marenä stay, maren_file.txt goes, [EMAIL_1] stays, blob {blob}", tool_name="maren")
    red = ct.Redactor()
    out = red.apply_identity(sts, [("maren", "USER"), ("email", "USER")])
    # Tool name is structural -> skipped
    assert '"name": "maren"' in out
    # When not a structural name: Unicode letters block mid-word matches, blobs and placeholders stay untouched
    sts2 = _trace(f"camareno and marenä stay, maren_file.txt goes, [EMAIL_1] stays, blob {blob}", tool_name="Bash")
    out2 = ct.Redactor().apply_identity(sts2, [("maren", "USER"), ("email", "USER"), ("person", "USER")])
    assert "camareno and marenä stay" in out2
    assert "[USER_1]_file.txt goes" in out2
    assert "[EMAIL_1] stays" in out2
    assert blob in out2


def test_sequential_identity_passes_never_corrupt_newly_inserted_placeholders():
    # Even if an earlier pass inserts [USER_1], a later pass must never match inside it.
    sts = _trace("hit alpha_omega and custom_tag")
    out = ct.Redactor().apply_identity(sts, [("alpha_omega", "USER"), ("user", "USER"), ("custom_tag", "PERSON")])
    assert "hit [USER_1] and [PERSON_1]" in out


def test_local_identity_reads_gitconfig_directly_and_handles_unicode_and_generics(tmp_path, monkeypatch):
    # No subprocess needed; reads ~/.gitconfig directly
    home = tmp_path / "mhalvorsen"
    home.mkdir()
    (home / ".gitconfig").write_text(
        "[core]\n\teditor = vim\n[user]\n\tname = \"José García\"\n\temail = hello@acme.io # work\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("USER", "ubuntu")        # generic -> skipped
    monkeypatch.setenv("USERNAME", "mark")      # 4-letter pure alpha -> skipped
    monkeypatch.setattr(ct, "HOME", str(home))

    class FakePw:
        pw_name = "jdoe4"                       # 5 chars with digit -> kept
        pw_gecos = "MacBook Pro,,,"             # generic full name -> skipped

    import pwd
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: FakePw())

    got = dict(_REAL_LOCAL_IDENTITY())
    assert "ubuntu" not in got
    assert "mark" not in got
    assert "MacBook Pro" not in got and "macbookpro" not in got
    assert "hello" not in got                   # email local-part is not extracted
    assert got["mhalvorsen"] == "USER"
    assert got["jdoe4"] == "USER"
    assert got["José García"] == "PERSON"
    assert got["josegarcia"] == "USER"          # ASCII-folded concatenated full name
    assert got["hello@acme.io"] == "EMAIL"


def test_local_identity_skips_single_word_names_generics_and_noreply_emails(tmp_path, monkeypatch):
    home = tmp_path / "ubuntu"
    home.mkdir()
    (home / ".gitconfig").write_text(
        "[user]\n\tname = Work\n\temail = 12345+maren@users.noreply.github.com\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("USER", "owner")
    monkeypatch.setenv("USERNAME", "macbook")
    monkeypatch.setattr(ct, "HOME", str(home))
    import pwd
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: type("P", (), {"pw_name": "ubuntu", "pw_gecos": "GitHub Actions"})())

    assert _REAL_LOCAL_IDENTITY() == []


def test_prep_runs_identity_pass(tmp_path, monkeypatch):
    rows = [
        {"type": "user", "sessionId": "s", "cwd": "/Users/mhalvorsen/proj",
         "message": {"role": "user", "content": "check https://api.marenhalvorsen.dev and mhalvorsen_export.csv"}},
        {"type": "assistant", "message": {"id": "m", "model": "claude-x", "role": "assistant",
         "content": [{"type": "text", "text": "Done for Maren Halvorsen."}]}},
    ]
    f = tmp_path / "s.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    monkeypatch.setattr(ct, "local_identity", lambda: [("mhalvorsen", "USER"), ("Maren Halvorsen", "PERSON"), ("marenhalvorsen", "USER")])
    out, red, harness = ct.prep(str(f), use_model=False)
    assert harness == "claude-code"
    for leaked in ("mhalvorsen", "marenhalvorsen", "Maren Halvorsen"):
        assert leaked not in out
    assert "https://api.[USER_1].dev" in out
    assert "[USER_2]_export.csv" in out
    assert "Done for [PERSON_1]." in out
    assert {x["rule"] for x in red.findings} == {"local_identity"}
