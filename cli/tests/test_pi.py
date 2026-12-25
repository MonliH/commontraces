"""pi's session files: a tree of rows, with summaries where the context was compacted."""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import commontraces as ct  # noqa: E402

HEAD = {"type": "session", "version": 3, "id": "x", "cwd": "/w"}


def row(i, parent, role, text):
    return {"type": "message", "id": i, "parentId": parent, "message": {"role": role, "content": [{"type": "text", "text": text}]}}


def said(rows):
    harness, _, msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in rows))
    assert harness == "pi"
    return [(m["role"], m["content"]) for m in msgs]


def test_a_compaction_is_kept_where_it_happened():
    rows = [HEAD, row("a", None, "user", "build it"), row("b", "a", "assistant", "built"),
            {"type": "compaction", "id": "c", "parentId": "b", "summary": "They built it. Mail jane@corp.example", "firstKeptEntryId": "b", "tokensBefore": 9},
            row("d", "c", "user", "now test it"), row("e", "d", "assistant", "tested")]
    out = said(rows)
    assert [r for r, _ in out] == ["user", "assistant", "user", "user", "assistant"]   # nothing before it is lost
    assert out[2][1] == ("The conversation history before this point was compacted into the following summary:\n\n"
                         "<summary>\nThey built it. Mail jane@corp.example\n</summary>")
    rows[3]["summary"] = ""
    assert len(said(rows)) == 4


def test_only_the_final_branch_is_the_conversation():
    rows = [HEAD, row("a", None, "user", "build it"), row("b", "a", "assistant", "try one"),
            row("c", "b", "user", "abandoned"), row("d", "c", "assistant", "abandoned too"),
            {"type": "branch_summary", "id": "e", "parentId": "b", "fromId": "d", "summary": "One way didn't work."},
            row("f", "e", "user", "try two"), {"type": "model_change", "id": "g", "parentId": "f", "modelId": "m"},
            row("h", "g", "assistant", "done"), {"type": "label", "id": "i", "parentId": "h", "targetId": "a", "label": "start"}]
    out = said(rows)
    assert [t for _, t in out][:2] == ["build it", "try one"] and [t for _, t in out][3:] == ["try two", "done"]
    assert out[2][0] == "user" and "came back from" in out[2][1] and "One way didn't work." in out[2][1]
    # going back to the first branch and on from there makes that one the conversation
    assert [t for _, t in said(rows + [row("j", "d", "user", "back here")])] == ["build it", "try one", "abandoned", "abandoned too", "back here"]


def test_files_without_a_tree_are_read_whole():
    old = [{k: v for k, v in r.items() if k not in ("id", "parentId")} for r in (row("a", None, "user", "one"), row("b", "a", "assistant", "two"))]
    assert [t for _, t in said([HEAD] + old)] == ["one", "two"]
    # a row that names itself as the one before it doesn't hang the cli
    assert [t for _, t in said([HEAD, row("a", "b", "user", "one"), row("b", "a", "assistant", "two")])] == ["one", "two"]
    # what was converted once reads back the same, so the site sees the same trace
    msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in [HEAD, row("a", None, "user", "one"), row("b", "a", "assistant", "two")]))[2]
    assert ct.msgs_sha(ct.detect_and_convert(ct.to_sts("pi", None, msgs, "t"))[2]) == ct.msgs_sha(msgs)


def failed(i, parent, model):
    return {"type": "message", "id": i, "parentId": parent, "message": {
        "role": "assistant", "content": [], "model": model, "stopReason": "error", "errorMessage": "404 no such model"}}


def test_a_call_that_failed_is_not_a_step():
    ok = row("c", "b", "assistant", "done")
    ok["message"]["model"] = "good"
    rows = [HEAD, row("a", None, "user", "build it"), failed("b", "a", "bad"), ok, failed("d", "c", "worse")]
    _, model, msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in rows))
    assert [(m["role"], m["content"]) for m in msgs] == [("user", "build it"), ("assistant", "done")]
    assert model == "good"   # and not the last one that was tried
    # one that broke off part way keeps what it had said, and a tool call needs no words
    rows[2]["message"]["content"] = [{"type": "thinking", "thinking": "hmm"}]
    rows[4]["message"]["content"] = [{"type": "toolCall", "id": "t", "name": "read", "arguments": {}}]
    msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in rows))[2]
    assert len(msgs) == 4 and msgs[1]["reasoningContent"] == "hmm" and msgs[3]["toolCalls"][0]["id"] == "t"
    # blank steps in the shared format, from a cli before this, go the same way
    old = ct.to_sts("pi", None, [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "", "model": "bad"}])
    assert [m["role"] for m in ct.detect_and_convert(old)[2]] == ["user"]
