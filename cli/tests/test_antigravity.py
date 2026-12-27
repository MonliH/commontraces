"""Google Antigravity conversations. Each test builds a database shaped like the ones
agy writes, from the field numbers the reader uses, with a small protobuf encoder."""
import base64, hashlib, json, os, sqlite3, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import commontraces as ct

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24
JPG = b"\xff\xd8\xff\xe0" + b"\x00" * 24
SCHEMA = """
create table trajectory_meta (trajectory_id text primary key, cascade_id text, trajectory_type integer, source integer);
create table steps (idx integer primary key, step_type integer, status integer, has_subtrajectory numeric, metadata blob,
                    error_details blob, permissions blob, task_details blob, render_info blob, step_payload blob, step_format integer);
create table gen_metadata (idx integer primary key, data blob, size integer);
create table executor_metadata (idx integer primary key, data blob);
create table parent_references (idx integer primary key, data blob);
create table trajectory_metadata_blob (id text default "main" primary key, data blob);
create table battle_mode_infos (idx integer primary key, data blob);
"""


def pb(*fields) -> bytes:
    """A protobuf message from (field number, value) pairs: a whole number goes in as a
    varint, text or bytes (another message, say) with its length in front."""
    def varint(n):
        out = b""
        while True:
            b, n = n & 0x7F, n >> 7
            out += bytes([b | (0x80 if n else 0)])
            if not n:
                return out
    out = b""
    for num, val in fields:
        if isinstance(val, int):
            out += varint(num << 3) + varint(val)
        else:
            val = val.encode() if isinstance(val, str) else val
            out += varint(num << 3 | 2) + varint(len(val)) + val
    return out


def step(typ, body, status=3, call="", turn="turn-1", error=""):
    md = pb((1, pb((1, 1797753388), (2, 582058217))), (12, turn)) + (pb((4, pb((1, call), (2, "a_tool")))) if call else b"")
    return typ, status, pb((1, typ), (4, status), (5, md)) + body + (pb((31, pb((2, error), (3, error)))) if error else b"")


def user(text, *media):
    return step(14, pb((19, pb((2, text), (3, pb((1, text)))) + b"".join(pb((9, m)) for m in media))))


def reply(text="", think="", calls=(), turn="turn-1"):
    body = pb((1, text), (3, think), (8, text)) + b"".join(pb((7, pb((1, i), (2, name), (3, json.dumps(args))))) for i, name, args in calls)
    return step(15, pb((20, body)), turn=turn)


def result(call, text="", *media, status=3, error=""):
    res = (pb((1, text)) if text else b"") + b"".join(pb((4, m)) for m in media)
    return step(132, pb((140, pb((1, pb((1, "Path"), (2, "x"))), (2, res)))), status, call, error=error)


def note(text, sender, heading=""):
    """A message delivered into the conversation: from another agent, or about a task."""
    return step(101, pb((114, pb((1, f"[Message] sender={sender} content={text}"), (2, pb((1, heading))), (3, "agent_message"),
                                 (4, pb((1, "m1"), (2, "me"), (3, sender), (4, text)))))))


def conversation(tmp_path, steps, cid="c1", folder="/home/jane/oss/tool", parent="", models=(("turn-1", "gemini-x-high"),)):
    d = tmp_path / "antigravity-cli" / "conversations"
    d.mkdir(parents=True, exist_ok=True)
    p = str(d / f"{cid}.db")
    db = sqlite3.connect(p)
    db.executescript(SCHEMA)
    meta = pb((1, pb((1, "file://" + folder))), (7, "file://" + folder), (18, "default-cli-project"))
    db.execute("insert into trajectory_metadata_blob values ('main', ?)", (meta + (pb((5, parent), (17, 1)) if parent else b""),))
    db.execute("insert into trajectory_meta values (?, ?, 4, 17)", ("t-" + cid, cid))
    for i, (turn, model) in enumerate(models):
        db.execute("insert into executor_metadata values (?, ?)", (i, pb((1, 2), (9, turn), (10, pb((1, pb((1, 1532), (28, model))))))))
    for i, (typ, status, payload) in enumerate(steps):
        db.execute("insert into steps (idx, step_type, status, has_subtrajectory, step_payload, step_format) values (?, ?, ?, 0, ?, 0)",
                   (i, typ, status, payload))
    db.commit()
    db.close()
    return p


def test_messages(tmp_path):
    p = conversation(tmp_path, [
        user("list the tests, PINE-1"),
        reply("On it.", "The tests are in tests/.\n\n", [("call_1", "run_command", {"CommandLine": "ls tests"})]),
        result("call_1", "Command exited with code 0.\n\nCommand output:\na_test.py\n"),
        reply("There is one, a_test.py.", turn="turn-2"),
    ], models=(("turn-1", "gemini-x-high"), ("turn-2", "gemini-y")))
    assert ct.sqlite_harness(p) == "antigravity"
    harness, model, msgs, title = ct.from_sqlite(p)
    assert (harness, model, title) == ("antigravity", "gemini-y", "")
    assert msgs == [
        {"role": "user", "content": "list the tests, PINE-1"},
        {"role": "assistant", "content": "On it.", "reasoningContent": "The tests are in tests/.", "model": "gemini-x-high",
         "toolCalls": [{"id": "call_1", "function": {"name": "run_command", "arguments": '{"CommandLine": "ls tests"}'}}]},
        {"role": "tool", "content": "Command exited with code 0.\n\nCommand output:\na_test.py\n", "toolCallId": "call_1"},
        {"role": "assistant", "content": "There is one, a_test.py.", "model": "gemini-y"},
    ]


def test_pictures(tmp_path):
    brain = tmp_path / "antigravity-cli" / "brain" / "c1"
    (brain / ".user_uploaded").mkdir(parents=True)
    kept = brain / ".user_uploaded" / "uploaded_media_1.png"
    kept.write_bytes(PNG)
    src = tmp_path / "shot.png"
    src.write_bytes(PNG + b"same")
    sha = hashlib.sha256(PNG + b"same").hexdigest()
    gone = str(brain / ".tempmediaStorage" / "media_gone.png")
    p = conversation(tmp_path, [
        user("what is in this?", pb((1, "image/png"), (5, str(kept)), (9, "shot.png"), (23, pb((1, "0" * 64), (2, 32))))),
        reply(calls=[("c1", "read_file", {}), ("c2", "read_file", {}), ("c3", "read_file", {}), ("c4", "read_file", {}), ("c5", "read_file", {})]),
        result("c1", "Showing binary file of type image/jpeg", pb((1, "image/jpeg"), (2, JPG))),  # the bytes are in the step
        result("c2", "Showing binary file", pb((1, "image/png"), (5, gone))),  # agy's copy is gone
        result("c3", "Showing binary file", pb((1, "image/png"), (5, gone), (23, pb((1, sha))), (25, "file://" + str(src)))),  # the file it came from is as it was
        result("c4", "Showing binary file", pb((1, "image/png"), (5, gone), (23, pb((1, "f" * 64))), (25, "file://" + str(src)))),  # that file has changed
        result("c5", "Showing binary file", pb((1, "application/pdf"), (5, gone))),
        user("and this?", pb((1, "image/png"), (5, str(src)))),  # a path outside agy's own folder, with nothing to check it by
    ])
    msgs = ct.from_sqlite(p)[2]
    assert [m["content"] for m in msgs] == [
        "what is in this?\n[image 1]", "", "Showing binary file of type image/jpeg\n[image 2]", "Showing binary file\n[image]",
        "Showing binary file\n[image 3]", "Showing binary file\n[image]", "Showing binary file\n[file left out: application/pdf]",
        "and this?\n[image]"]
    assert [(a["type"], base64.b64decode(a["data"])) for a in ct.attachments(msgs)] == [
        ("image/png", PNG), ("image/jpeg", JPG), ("image/png", PNG + b"same")]
    assert [len(m.get("attachments") or []) for m in msgs] == [1, 0, 1, 0, 1, 0, 0, 0]
    assert all("attachments" not in m for m in ct.from_sqlite(p, images=False)[2])


def test_no_images_skips_media_lookups(tmp_path, monkeypatch):
    pic = pb((1, "image/png"), (5, str(tmp_path / "antigravity-cli" / "brain" / "pic.png")))
    src = pb((1, "image/png"), (23, pb((1, hashlib.sha256(PNG).hexdigest()))), (25, str(tmp_path / "src.png")))
    p = conversation(tmp_path, [
        user("look", pic, pb((1, "application/pdf"))),
        step(15, pb((20, pb((1, "here"), (20, pb((1, "image/jpeg"), (2, JPG))))))),
        step(101, pb((114, pb((4, pb((4, "note"))), (6, pic))))),
        result("c1", "read", src),
    ])

    def unexpected(*args):
        raise AssertionError("pictures are off: no media path, file or cache lookup expected")

    monkeypatch.setattr(ct, "_agy_path", unexpected)
    monkeypatch.setattr(ct, "open", unexpected, raising=False)
    monkeypatch.setattr(ct.glob, "glob", unexpected)
    msgs = ct.from_sqlite(p, images=False)[2]
    mark = "[image left out: pictures are turned off]"
    assert [m["content"] for m in msgs] == [
        f"look\n{mark}\n[file left out: application/pdf]", f"here\n{mark}", f"note\n{mark}", f"read\n{mark}"]
    assert not ct.attachments(msgs)


def test_no_images_batch_summary_does_not_hide_pictures_later(tmp_path, monkeypatch):
    pic = tmp_path / "antigravity-cli" / "pic.png"
    p = conversation(tmp_path, [user("look", pb((1, "image/png"), (5, str(pic))))])
    pic.write_bytes(PNG)
    cache = {}

    def no_picture(path, *args, **kw):
        assert path != str(pic)
        return open(path, *args, **kw)

    with monkeypatch.context() as patch:
        patch.setattr(ct, "KEEP_IMAGES", False)
        patch.setattr(ct, "open", no_picture, raising=False)
        assert ct.session_info(p, cache=cache)["images"] == 0
    assert ct.session_info(p, cache=cache)["images"] == 1


def test_errors_and_notes(tmp_path):
    p = conversation(tmp_path, [
        user("read both files"),
        reply(calls=[("c1", "read_file", {"Path": "a"}), ("c2", "read_file", {"Path": "b"})]),
        result("c1", status=7, error="file does not exist"),
        result("c2", status=6),
        step(101, pb((114, pb((1, "Remember to work efficiently."), (2, pb((1, "Reminder"))), (3, "work_efficiently_reminder"))))),
        step(17, pb((24, pb((3, pb((1, "The model is overloaded."), (2, "overloaded"))))))),
        step(23, pb((30, pb((5, "Earlier, the user asked to read two files."), (10, "Reading files"))))),
        note('Task id "c1/task-4" finished with result:\nKIWI-2', "c1/task-4", "Background echo finished"),
        reply("Neither could be read."),
    ])
    msgs = ct.from_sqlite(p)[2]
    assert [(m["role"], m["content"]) for m in msgs] == [
        ("user", "read both files"), ("assistant", ""), ("tool", "file does not exist"), ("tool", "[canceled]"),
        ("user", ct.SUMMARY["compaction"] + "\n\n<summary>\nEarlier, the user asked to read two files.\n</summary>"),
        ("system", 'Background echo finished:\nTask id "c1/task-4" finished with result:\nKIWI-2'), ("assistant", "Neither could be read.")]
    assert [m.get("toolCallId") for m in msgs[2:4]] == ["c1", "c2"]


def test_subagents_folders_and_listing(tmp_path, monkeypatch):
    top = conversation(tmp_path, [user("ask a subagent for a word"), reply(calls=[("c1", "invoke_subagent", {"Prompt": "say PLUM"})]),
                                  result("c1", "Created the following subagent"), note("PLUM", "kid", "Message from Helper (self)"),
                                  reply("It said PLUM.")], cid="top", folder="/home/jane/my%20tool")
    kid = conversation(tmp_path, [note("say PLUM", "top", "Message from Parent Agent"), reply(calls=[("c9", "send_message", {"Message": "PLUM"})]),
                                  result("c9", 'Message sent to "top".'), reply("PLUM")], cid="kid", parent="top")
    conversation(tmp_path, [], cid="empty")  # agy leaves one behind when a run fails before its first step
    assert [(m["role"], m["content"]) for m in ct.from_sqlite(top)[2]][3] == ("system", "Message from Helper (self):\nPLUM")
    assert [(m["role"], m["content"]) for m in ct.from_sqlite(kid)[2]] == [
        ("user", "say PLUM"), ("assistant", ""), ("tool", 'Message sent to "top".'), ("assistant", "PLUM")]
    assert ct.session_folder(top) == "/home/jane/my tool" and ct.session_folder(kid) == "/home/jane/oss/tool"
    for k in ct.SQLITE_SOURCES:
        monkeypatch.setitem(ct.SQLITE_SOURCES, k, [])
    monkeypatch.setitem(ct.SQLITE_SOURCES, "antigravity", [str(tmp_path / "antigravity-cli" / "conversations" / "*.db")])
    monkeypatch.setattr(ct, "SOURCES", {})
    assert [(h, ref) for h, ref, _ in ct.discover()] == [("antigravity", top)]
    assert sorted((h, ref) for h, ref, _ in ct.discover(True)) == [("antigravity", kid), ("antigravity", top)]
    out, red, harness = ct.prep(top, False)
    head = json.loads(out.splitlines()[0])
    assert (harness, head["harness"], head["model"]) == ("antigravity", "antigravity", "gemini-x-high")
    assert "It said PLUM." in out and "/home/jane" not in out


def test_model_of_a_turn_still_running(tmp_path):
    p = conversation(tmp_path, [user("hello"), reply("Hello.")], models=())
    db = sqlite3.connect(p)
    db.execute("insert into gen_metadata values (0, ?, 0)", (pb((1, pb((19, "gemini-x"), (21, "Gemini X (High)"))), (4, "turn-1")),))
    db.commit()
    db.close()
    harness, model, msgs, _ = ct.from_sqlite(p)
    assert model == "gemini-x" and msgs == [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "Hello."}]


def test_a_compaction_is_kept_where_it_happened(tmp_path):
    path = conversation(tmp_path, [user("read both files"), reply("read"),
                                   step(23, pb((30, pb((5, "<summary>\nThey asked for two files.\n</summary>"), (10, "Reading files"))))),
                                   step(23, pb((30, pb((10, "No text in this one"))))), reply("done")])
    msgs = ct.from_antigravity(path)[0]
    assert [m["role"] for m in msgs] == ["user", "assistant", "user", "assistant"]
    assert msgs[2]["content"] == ("The conversation history before this point was compacted into the following summary:\n\n"
                                  "<summary>\nThey asked for two files.\n</summary>")
