"""Identity-seeded redaction: local OS username, full name and git config are
redacted case-insensitively, including inside filenames, domains and subdomains."""
import json, os, subprocess, sys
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
    # Valid JSONL preserved
    for line in out.splitlines():
        json.loads(line)


def test_identity_respects_boundaries_tool_names_and_packed_blobs():
    blob = "A" * 120 + "maren" + "B" * 120
    sts = _trace(f"camareno is safe, maren_file.txt is not, blob {blob}", tool_name="maren")
    red = ct.Redactor()
    out = red.apply_identity(sts, [("maren", "USER"), ("ann", "USER")])
    # Does not cut into ordinary words (mid-letter)
    assert "camareno is safe" in out
    # Tool name is structural and left alone, so tool name "maren" is skipped
    assert '"name": "maren"' in out
    # When not a structural name, packed base64 blobs and existing placeholders stay untouched
    sts2 = _trace(f"camareno is safe, maren_file.txt is not, [EMAIL_1] stays, blob {blob}", tool_name="Bash")
    out2 = ct.Redactor().apply_identity(sts2, [("maren", "USER"), ("email", "USER")])
    assert "camareno is safe" in out2
    assert "[USER_1]_file.txt is not" in out2
    assert "[EMAIL_1] stays" in out2
    assert blob in out2


def test_local_identity_harvests_os_and_git_and_skips_generics(monkeypatch):
    monkeypatch.setenv("USER", "ubuntu")        # generic -> skipped
    monkeypatch.setenv("USERNAME", "ed")        # too short (< 4) -> skipped
    monkeypatch.setattr(ct, "HOME", "/Users/mhalvorsen")

    class FakePw:
        pw_name = "mhalvorsen"
        pw_gecos = "Maren Halvorsen,,,"

    import pwd
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: FakePw())

    def fake_run(cmd, **_kw):
        assert cmd[:3] == ["git", "config", "--global"]
        return subprocess.CompletedProcess(
            cmd, 0,
            "user.name Maren Halvorsen\nuser.email maren.h@acme.io\n",
            "",
        )
    monkeypatch.setattr(subprocess, "run", fake_run)

    got = dict(_REAL_LOCAL_IDENTITY())
    assert "ubuntu" not in got and "ed" not in got
    assert got["mhalvorsen"] == "USER"
    assert got["Maren Halvorsen"] == "PERSON"
    assert got["marenhalvorsen"] == "USER"
    assert got["maren.h@acme.io"] == "EMAIL"
    assert got["maren.h"] == "USER"


def test_local_identity_skips_noreply_git_email(monkeypatch):
    monkeypatch.delenv("USER", raising=False)
    monkeypatch.delenv("USERNAME", raising=False)
    monkeypatch.setattr(ct, "HOME", "/home/ubuntu")
    import pwd
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: type("P", (), {"pw_name": "ubuntu", "pw_gecos": ""})())
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_kw: subprocess.CompletedProcess(
        cmd, 0, "user.email 12345+maren@users.noreply.github.com\n", ""))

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
