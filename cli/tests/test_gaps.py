"""What used to get past the rules, and what they have to leave alone. Every value is made up."""
import json, time, os, sys
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import commontraces as ct

KEYS = {"aws": "AKIA" + "IOSFODNN7EXAMPL3", "github": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
        "anthropic": "sk-ant-api03-" + "Ab3dEf9hIj2kLm5nOp8qRs1tUv4wXy7z", "hf": "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
        "google": "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q", "stripe": "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"}
PEM = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
BODY = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"

LEAKS = [  # what it is, the text, what mustn't be in it afterwards
    # a username, once a path has given it away
    ("project folder", "/home/mariasilva/.claude/projects/-home-mariasilva-proj/x.jsonl", "mariasilva"),
    ("project folder alone", "ls projects\n-home-mariasilva-proj", "mariasilva"),
    ("project folder, Windows", "projects/C--Users-mariasilva-proj", "mariasilva"),
    ("ls -l", "/home/mariasilva/p\ndrwxr-xr-x 2 mariasilva mariasilva 4096 Dec 1 .", "mariasilva"),
    ("shell prompt", "/home/mariasilva/p\nmariasilva@notebook:~$ psql mariasilva_dev", "mariasilva"),
    ("url-encoded", "file%3A%2F%2F%2Fhome%2Fmariasilva%2Fproj", "mariasilva"),
    ("mounted disk", "/run/media/mariasilva/disk", "mariasilva"),
    ("escaped again", "C:\\\\\\\\Users\\\\\\\\mariasilva\\\\\\\\x", "mariasilva"),
    ("dotfiles", "/home/mariasilva/.ssh/config\ncreated by mariasilva", "mariasilva"),
    ("another case", "/Users/mariasilva/p by MariaSilva", "MariaSilva"),
    ("a dot in it", "/home/maria.silva/p\n-home-maria-silva-p", "maria-silva"),
    ("a short one", "/home/ana/p in ~/.claude/projects/-home-ana-p by ana@box", "ana"),
    ("commit address", "Author: M <12345678+mariasilva@users.noreply.github.com>", "mariasilva"),
    # a short name, known from its home folder, in the bundles and domains named after it
    ("bundle id", "/Users/ana/.x local.ana.app com.ana.hub and com.ana.hub.plist", "ana"),
    # a secret, once an address has given it away
    ("password again", "DB=postgres://app:Tr0ub4dor3x@db/x\nmysql -pTr0ub4dor3x", "Tr0ub4dor3x"),
    ("token again", "API_TOKEN=Zk39fjQm20fjsk2lPx81\necho Zk39fjQm20fjsk2lPx81", "Zk39fjQm20fjsk2lPx81"),
    # the end of a sentence
    ("ip and a full stop", "The server is 93.184.216.34.", "93.184.216.34"), ("phone and a full stop", "Call me at 415-555-0182.", "415-555-0182"),
    # phones outside North America, and with nothing between the digits
    ("+1", "call +14155550182", "4155550182"), ("+55", "+55 11 98765-4321", "98765"), ("+55 together", "+5511987654321", "987654321"),
    ("wa.me", "https://wa.me/5511987654321", "987654321"), ("wa.me with a plus", "https://wa.me/+5511987654321", "987654321"), ("Brazil", "(11) 98765-4321", "98765"), ("Brazil, landline", "(11) 3456-7890", "3456"),
    ("+44", "+44 20 7946 0958", "7946"), ("+33", "+33 6 12 34 56 78", "34 56"), ("+49", "+49 30 901820123", "901820123"),
    # numbers for people, companies and accounts, by their check digits
    ("CPF", "cpf 529.982.247-25", "529.982"), ("CPF, digits", "CPF: 52998224725", "52998224725"), ("CNPJ", "11.222.333/0001-81", "11.222"),
    ("IBAN", "GB82 WEST 1234 5698 7654 32", "5698"),
    # addresses
    ("ipv6", "addr 2804:14c:5b8a:9f01:a1b2:c3d4:e5f6:7788 dev", "2804:14c"), ("low ip", "at 5.9.123.45 now", "5.9.123.45"),
    ("low ip in a url", "http://5.9.12.45:8080/", "5.9.12.45"), ("ip in a name", "ec2-54-201-33-18.us-west-2.compute.amazonaws.com", "54-201"),
    ("network card", "ether a4:83:e7:2b:9c:10", "a4:83"),
    # secrets with a shape or a name the rules didn't know
    ("no user", "redis://:hunter2secret@redis:6379/0", "hunter2secret"), ("@ in it", "postgres://app:Str0ng@Pass99@db:5432/x", "Pass99"),
    ("/ in it", "postgres://app:Str0ng/Pass99@localhost/x", "Pass99"), ("Cookie", "Cookie: a=1; sid=9f8e7d6c5b4a3f2e1d", "9f8e7d6c5b4a3f2e1d"),
    ("Basic", "Authorization: Basic bWFyaWE6czNuaDRmMHJ0ZQ==", "bWFyaWE6czNuaDRmMHJ0ZQ"), ("short password", "DB_PASSWORD=hunter22", "hunter22"),
    ("symbols", "PASSWORD=P@ss!w0rd#2026", "w0rd"), ("senha", "senha: Xk29fjsl20", "Xk29fjsl20"),
    ("PASS=", "PASS=Tr0ub4dor3x", "Tr0ub4dor3x"), ("private key env", "PRIVATE_KEY=Zk39fjQm20fjsk2lPx8123456789abcdef", "Zk39fjQm20fjsk"),
    ("Azure account key", "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==", "Eby8vdM02"),
    ("authorization token", "curl -H 'Authorization: token 9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c' https://x.test", "9f8e7d6c5b4"),
    ("authorization api key", "authorization: Api-Key Zk39fjQm20fjsk2lPx8123456789abcdef", "Zk39fjQm20fjsk"),
    ("Discord webhook", "https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz1234567890AbCdEfGhIjKlMnOpQrSt", "AbCdEfGh"),
    ("Telegram bot", "bot token 123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", "AAHdqTcv"),
    ("Google OAuth secret", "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5d4c", "9f8e7d6c5b4"),
    ("URL password", "https://x.test/invite?password=Tr0ub4dor3x12", "Tr0ub4dor3x12"),
    ("email, %40", "mailto:jane%40acme.io", "jane%40acme.io"), ("phone, no gap", "call (415)555-0182", "415)555"),
    ("cut key", f"{PEM}\n{BODY}\n[truncated]", BODY), ("cut key, numbered", f"     1→{PEM}\n     2→{BODY}\n     3→{BODY}\n", BODY),
    # an address that isn't an example
    ("ends like a vendor's", "joao@myopenai.com", "joao"), ("a person at one", "jane.doe@openai.com", "jane.doe"),
    ("after a picture", "data:image/png;base64,iVBORw0KGgo=\nAPI_KEY=Zk39fjQm20fjsk2lPx81", "Zk39fjQm20fjsk2lPx81"),
]
KEEP = ["v1.2.3.4 and 1.2.3.4.5, Chrome/120.0.6099.109, 127.0.0.1, 10.0.0.5, http://192.168.0.1/", "+1734567890\n+1734567890123\n+2024-12-01 10:00",
        "+ 10 20 30\n+10 20 30 40 50", "3f2a9c1e-7b4d-4e8a-9c1f-2d3e4f5a6b7c 9f8e7d6c5b4a39281706f5e4d3c2b1a0", "2026-12-20 10:00:00 12:34:56 2024:12:01",
        "password: str\npwd = os.path.join(a, b2)\nPASSWORD=$OTHER_1\npassword = password2\npassword: z.string().min(8)\npassword=\nnext_line_2",
        "password = sha256(x)\nPWD=/srv/app2", "np.max(a) max-width", "http://localhost:3000/@vite/client http://host:8080/a@b.c",
        "BYPASS=Tr0ub4dor3x PASS=abc Authorization: none of this GOCSPX- is a prefix 1234567:not-a-telegram-token",
        "https://x.test/?question=hello&password=", "com.ana.hub local.ana.app",
        "a basic understanding, basic authentication", "01:00:5e:00:00:fb 02:42:ac:11:00:02 00:00:00:00:00:00 aa:bb:cc:dd:ee:ff",
        "2001:db8::1 2606:4700:4700::1111 ::1 fe80::1", "111.111.111-11 529.982.247-26", "GB82 WEST 1234 5698 7654 33",
        "noreply@anthropic.com test@example.com support@openai.com", "cookie: banner",
        "router.push('/home/ubuntu')", "/home/ubuntu/x and ubuntu"]


def clean(text):
    red = ct.Redactor()
    out = red.spread(red.apply_structured(json.dumps({"type": "message", "message": {"role": "tool", "content": text}}) + "\n"))
    assert ct.scan_secrets(out) == []  # the site would take it
    return json.loads(out)["message"]["content"]


@pytest.mark.parametrize("what,text,gone", LEAKS, ids=[x[0] for x in LEAKS])
def test_taken_out(what, text, gone):
    assert gone in text and gone not in clean(text)


@pytest.mark.parametrize("text", KEEP)
def test_left_alone(text):
    assert clean(text) == text


@pytest.mark.parametrize("name", KEYS)
def test_a_key_at_the_start_of_a_line_a_tool_wrote(name):
    """A tool call's arguments are JSON in a string: a line in the file it writes starts
    after a \\n escape. The rules, and the site's check, read that as a letter before the key."""
    args = json.dumps({"file_path": ".env", "content": f"# keys\n{KEYS[name]}\nmail jane@acme.io\n52.14.200.7"})
    sts = ct.to_sts("claude-code", "m", [{"role": "user", "content": "x"}, {"role": "assistant", "content": "", "toolCalls": [
        {"id": "c", "function": {"name": "Write", "arguments": args}}]}])
    assert ct.scan_secrets(sts)
    out = ct.Redactor().apply_structured(sts)
    got = json.loads(json.loads(out.splitlines()[2])["message"]["toolCalls"][0]["function"]["arguments"])  # still JSON
    assert got["content"].startswith("# keys\n[") and KEYS[name] not in out and got["content"].endswith("mail [EMAIL_1]\n[IP_1]")
    # and in JSON a tool printed that was cut short, so it can't be opened
    cut = '{"log": "start\\n' + KEYS[name] + "\\nend [cut"
    assert ct.scan_secrets(json.dumps({"content": cut}) + "\n")
    assert KEYS[name] not in clean(cut) and clean(cut).endswith("]\\nend [cut")


NUMBERS = {"card_number": 5555555555554444, "cpf": 52998224725, "phone": 4155550182, "wa": 5511987654321, "order": 1734567890, "big": 12345678901234567890, "ok": 200}


def test_a_number_in_json_a_tool_printed():
    got = json.loads(clean(json.dumps(NUMBERS)))
    assert {k for k, v in got.items() if v != NUMBERS[k]} == {"card_number", "cpf", "wa"}
    assert got["card_number"] == "[CARD_1]" and got["big"] == NUMBERS["big"] and got["ok"] == 200


def test_a_windows_name_that_starts_like_an_escape():
    assert clean("C:\\Users\\nina\\x") == "C:\\Users\\[USER_1]\\x"


def test_a_word_is_not_taken_for_a_username():
    # a page of a site, an account that runs software, and a short name that is also a word
    assert clean("open /home/dashboards/1 to see the dashboards") == "open /home/[USER_1]/1 to see the dashboards"
    assert clean("src/home/settings/index.ts and settings").endswith("/index.ts and settings")
    assert clean("/home/deploy/.ssh and deploy it, deploy@box") == "/home/[USER_1]/.ssh and deploy it, [USER_1]@box"
    assert clean("/home/max/.ssh np.max(a) --max-old-space /p/-home-max-x") == "/home/[USER_1]/.ssh np.max(a) --max-old-space /p/-home-[USER_1]-x"


def test_what_this_machine_knows_about_you(tmp_path, monkeypatch):
    monkeypatch.undo()
    monkeypatch.setattr(ct, "HOME", str(tmp_path / "mariasilva"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "none"))
    monkeypatch.setattr("getpass.getuser", lambda: "root")
    monkeypatch.setattr("socket.gethostname", lambda: "marias-x1.lan")
    (tmp_path / "mariasilva").mkdir()
    (tmp_path / "mariasilva" / ".gitconfig").write_text('[user]\n\tname = "Maria da Silva"\n\temail = maria@acme.io\n[core]\n\tname = no\n')
    own = ct.own_names()
    assert own == [("mariasilva", "USER"), ("marias-x1", "HOST"), ("maria@acme.io", "EMAIL"), ("Maria da Silva", "PERSON")]
    red = ct.Redactor()
    assert red.spread("mariasilva on marias-x1, Maria da Silva, maria.da.silva, Mariana", own) == "[USER_1] on [HOST_1], [PERSON_1], [PERSON_1], Mariana"
    f = tmp_path / "s.jsonl"
    f.write_text(ct.to_sts("pi", "m", [{"role": "user", "content": "whoami"}, {"role": "tool", "content": "mariasilva"}]))
    assert "mariasilva" not in ct.prep(str(f), False)[0]


REMINDER = "<system-reminder>\nContents of CLAUDE.md: the client is Acme\n</system-reminder>"


def test_a_projects_instructions_file_goes_with_its_heading():
    block = "# AGENTS.md instructions for /home/nina/acme-secret\n\n<INSTRUCTIONS>\nnever name Acme\n</INSTRUCTIONS>"
    codex = lambda role, text: {"type": "response_item", "payload": {"type": "message", "role": role, "content": [{"type": "input_text", "text": text}]}}
    rows = [codex("user", block), codex("user", block + "\nfix the tests"), codex("assistant", "ok")]
    _h, _m, msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in rows))
    assert [m["content"] for m in msgs] == ["fix the tests", "ok"]
    # a trace cleaned by an earlier version has the heading and not the block
    old = ct.to_sts("codex", None, [{"role": "user", "content": "# AGENTS.md instructions for /home/[USER_1]/acme-secret"}] + msgs)
    assert ct.detect_and_convert(old)[2] == msgs
    mine = "# AGENTS.md instructions for new people\nwrite them, please"
    assert ct._clean(mine) == mine


def test_reminders_around_a_tools_result():
    tool = lambda text: ct._msg("tool", text)["content"]
    assert tool("1\tx = 1\n\n" + REMINDER + "\n" + REMINDER) == "1\tx = 1"
    assert tool(REMINDER + "\nok") == "ok" and tool(REMINDER) == ""
    middle = "a\n" + REMINDER + "\nb"  # it may be in the file the tool read
    assert tool(middle) == middle and tool("  x \n") == "  x \n"
    assert tool("<system-reminder>" * 50_000) == "<system-reminder>" * 50_000


def test_long_runs_are_read_once():
    """The site reads what anyone sends, one upload at a time: twice the text takes twice the time and not four times."""
    tool, many = lambda text: ct._msg("tool", text)["content"], REMINDER * 30_000
    for read, text, left in ((tool, many + "ok", "ok"), (tool, "ok" + many, "ok"), (ct._clean, "#" * 100_000 + REMINDER, "#" * 100_000),
                             (ct._clean, "# AGENTS.md instructions for " + " " * 200_000 + "x" + REMINDER, None)):
        t0 = time.perf_counter()
        got = read(text)
        assert time.perf_counter() - t0 < 2, text[:40]
        assert left is None or got == left


WORDS = ["ask Nina Park about mariasilva's laptop", "mail nina@acme.io or bob@acme.io, 415-555-0182, Tr0ub4dor3x, settings"]
KNOWN = [{"value": "Nina Park", "placeholder": "[PERSON_1]", "kind": "pii"}, {"value": "mariasilva", "placeholder": "[USER_1]", "kind": "pii"},
         {"value": "nina@acme.io", "placeholder": "[EMAIL_1]", "kind": "pii"}, {"value": "Tr0ub4dor3x", "placeholder": "[SECRET_4]", "kind": "secret"},
         {"value": "settings", "placeholder": "[USER_2]", "kind": "pii"}]
BESIDE = "/home/[USER_1]/.ssh src/home/[USER_2]/a.ts [PERSON_1] [EMAIL_1] [EMAIL_7] [SECRET_4]"
CLEANED = ["ask [PERSON_1] about [USER_1]'s laptop", "mail [EMAIL_1] or [EMAIL_8], [PHONE_1], [SECRET_4], settings"]


def test_the_title_and_notes_follow_the_trace():
    assert ct.clean_words(WORDS, BESIDE, KNOWN) == CLEANED
    assert ct.clean_words(["fix the login \\n page", ""], BESIDE, KNOWN) == ["fix the login \\n page", ""]


def test_a_name_the_trace_shows_only_in_a_listing():
    red = ct.Redactor()
    trace = red.spread(red.apply_rules("/home/mariasilva/p\ndrwx 2 mariasilva mariasilva ."))
    assert "mariasilva" not in trace
    assert ct.clean_words(["on mariasilva's box"], trace, red.replaced()) == ["on [USER_1]'s box"]


def test_a_list_of_accounts_doesnt_hold_things_up():
    """The site runs this on what anyone sends: the work can't grow with names times text."""
    many = " ".join(f"/home/person{i}x/.a" for i in range(3000))
    t0, looked = time.perf_counter(), []
    red = ct.Redactor()
    red.name_rx = lambda *a: looked.append(a[0])
    red.spread(red.apply_rules(many))
    assert len(looked) == ct.MAX_NAMES and time.perf_counter() - t0 < 5
    big = "/home/[USER_1]/.a " * 200_000  # a comment's names aren't looked for in the whole trace
    t0 = time.perf_counter()
    assert "person" not in ct.clean_words([many[:4000]], big)[0] and time.perf_counter() - t0 < 5


def test_the_inside_of_a_placeholder_is_left_alone():
    """The model tags "EMAIL_1" in "[EMAIL_1]" now and then, which became "[[EMAIL_2]]"."""
    text = json.dumps({"type": "message", "message": {"role": "user", "content": "mail [EMAIL_1]"}}) + "\n"
    assert ct.Redactor().apply_values(text, [("EMAIL_1", "EMAIL")], "privacy-filter") == text


def test_upload_cleans_the_title_and_notes(tmp_path, monkeypatch):
    f, sent = tmp_path / "s.jsonl", []
    rows = [{"type": "user", "sessionId": "s", "uuid": "1", "message": {"role": "user", "content": "mail nina@acme.io, " + "then fix it"}},
            {"type": "assistant", "sessionId": "s", "uuid": "2", "message": {"id": "m", "role": "assistant", "content": [{"type": "text", "text": "ok"}]}}]
    f.write_text("\n".join(json.dumps(r) for r in rows))
    monkeypatch.setattr(ct, "upload_draft", lambda site, tok, content, title, notes="", outcome="", anonymous=False:
                        (sent.append((title, notes)), {"id": 1, "review_url": "u"})[1])
    monkeypatch.setattr(ct, "remind_uploaded", lambda *_: None)
    monkeypatch.setattr(ct, "record_upload", lambda *_: None)
    said = []
    r = ct.upload_one("http://x", "tok", str(f), title="mail nina@acme.io", notes="bob@acme.io knows", yes=True, interactive=False, out=said.append, force=True)
    assert sent == [("mail [EMAIL_1]", "[EMAIL_2] knows")] and r["title"] == "mail [EMAIL_1]"
    assert any("title and the notes" in x for x in said) and not any("bob@" in x for x in said)
