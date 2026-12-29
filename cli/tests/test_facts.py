"""What a session used, in its header. Every log here is made up."""
import json, sys, os
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import commontraces as ct


def jsonl(rows):
    return "\n".join(json.dumps(r) for r in rows) + "\n"


def tokens(i, r, w, o):
    return dict(zip(ct.USAGE, (i, r, w, o)))


def said(mid, usage, at="10:00:05", block=None, model="claude-x", version="2.1.0"):
    m = {"id": mid, "model": model, "role": "assistant", "content": [block or {"type": "text", "text": "ok"}]}
    if usage:
        m["usage"] = dict(zip(("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens", "output_tokens"), usage))
    return {"type": "assistant", "sessionId": "s", "version": version, "timestamp": f"2026-01-02T{at}.000Z", "message": m}


def asks(text="fix it", at="10:00:00", **kw):
    return {"type": "user", "sessionId": "s", "version": "2.1.0", "timestamp": f"2026-01-02T{at}.000Z",
            "message": {"role": "user", "content": text}, **kw}


def agent_call(tid):
    return {"type": "tool_use", "id": tid, "name": "Agent", "input": {}}


def agent_back(tid, agent):
    return asks([{"type": "tool_result", "tool_use_id": tid, "content": "done"}], toolUseResult={"agentId": agent} if agent else "it failed")


def session(tmp_path, rows, **agents):
    """A session's log with its sub-agents' logs beside it, as Claude Code keeps them."""
    p = tmp_path / "s.jsonl"
    p.write_text(jsonl(rows))
    for name, logged in agents.items():
        d = tmp_path / "s" / "subagents"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"agent-{name}.jsonl").write_text(jsonl(logged))
    return str(p)


def head_of(path):
    return json.loads(ct.prep(path, use_model=False)[0].split("\n")[0])


def test_claude_code_counts_a_reply_once(tmp_path):
    rows = [asks(), said("m1", (3, 100, 20, 5)), said("m1", (3, 100, 20, 9), "10:00:07", {"type": "tool_use", "id": "t", "name": "Bash", "input": {}}),
            said("m2", (1, 120, 0, 4), "10:01:30", version="2.1.1"), said("m3", (0, 0, 0, 0), "10:01:30", model="<synthetic>", version="2.1.1")]
    head = head_of(session(tmp_path, rows))
    assert head["usage"] == tokens(4, 220, 20, 13)
    assert head["duration_ms"] == 90_000 and head["harness_version"] == "2.1.1"
    assert head["subagents"] == {"count": 0}
    assert "2026-01-02" not in json.dumps(head)  # how long it took, never when


def test_claude_code_usage_that_is_partly_missing_is_left_out(tmp_path):
    head = head_of(session(tmp_path, [asks(), said("m1", (3, 0, 0, 5)), said("m2", None)]))
    assert "usage" not in head and head["duration_ms"] == 5000


def test_subagents_are_apart_from_the_session(tmp_path):
    # The parent runs 12 seconds and the sub-agent 8 of those: the session took 12, not 20.
    rows = [asks(), said("m1", (1, 0, 0, 2), "10:00:01", agent_call("t1")), agent_back("t1", "a1"), said("m2", (1, 0, 0, 2), "10:00:12")]
    head = head_of(session(tmp_path, rows, a1=[asks(at="10:00:02"), said("n1", (10, 20, 30, 40), "10:00:10")]))
    assert head["usage"] == tokens(2, 0, 0, 4) and head["duration_ms"] == 12_000
    assert head["subagents"] == {"count": 1, "usage": tokens(10, 20, 30, 40)}


def test_subagents_that_are_not_all_there(tmp_path):
    rows = [asks(), said("m1", (1, 0, 0, 2), block=agent_call("t1")), agent_back("t1", "a1"), said("m2", (1, 0, 0, 2))]
    assert "subagents" not in head_of(session(tmp_path, rows))                        # its log is gone
    assert "subagents" not in ct.session_facts(jsonl(rows), "claude-code")            # nowhere to look
    assert head_of(session(tmp_path, rows, a1=[asks(), said("n1", None)]))["subagents"] == {"count": 1}
    rows[2] = agent_back("t1", None)                                                  # it never started
    assert head_of(session(tmp_path / "s", rows))["subagents"] == {"count": 0}
    del rows[2]                                                                       # no telling if it did
    assert "subagents" not in head_of(session(tmp_path / "s", rows))


def test_a_skill_that_ran_in_a_subagent_counts_as_one(tmp_path):
    skill = lambda back: [asks(), said("m1", (1, 0, 0, 2), block={"type": "tool_use", "id": "t1", "name": "Skill", "input": {}}), {**agent_back("t1", None), **back}]
    assert "subagents" not in head_of(session(tmp_path, skill({"toolUseResult": {"status": "forked", "agentId": "a9"}})))  # its log is gone
    assert head_of(session(tmp_path, skill({"toolUseResult": {"success": True}})))["subagents"] == {"count": 0}            # most run in the session


def test_subagents_that_started_their_own(tmp_path):
    rows = [asks(), said("m1", (1, 0, 0, 2), block=agent_call("t1")), agent_back("t1", "a1")]
    a1 = [asks(), said("n1", (1, 1, 1, 1), block=agent_call("u1")), agent_back("u1", "a2")]
    assert "subagents" not in head_of(session(tmp_path, rows, a1=a1))
    assert head_of(session(tmp_path, rows, a1=a1, a2=[asks(), said("o1", (2, 2, 2, 2))]))["subagents"] == {"count": 2, "usage": tokens(3, 3, 3, 3)}


def test_older_logs_with_the_subagents_rows_inside(tmp_path):
    theirs = {**said("n1", (1000, 0, 0, 2000), "10:09:00"), "isSidechain": True}
    head = head_of(session(tmp_path, [asks(), said("m1", (1, 0, 0, 2)), theirs]))
    assert head["usage"] == tokens(1, 0, 0, 2) and head["duration_ms"] == 5000 and "subagents" not in head
    alone = head_of(session(tmp_path, [{**asks(), "isSidechain": True}, theirs]))  # a sub-agent's own log
    assert alone["usage"] == tokens(1000, 0, 0, 2000)


def test_a_claude_code_session_branched_from_another():
    copied, new = said("m1", (1000, 0, 0, 5)), said("m2", (1, 0, 0, 2))
    marked = {**copied, "forkedFrom": {"sessionId": "r", "messageUuid": "u"}}           # /branch
    assert ct.session_facts(jsonl([asks(), marked, new]), "claude-code") == {"harness_version": "2.1.0"}
    derived = lambda via: {"type": "derived-from", "v": 1, "sessionId": "s", "sessions": [{"type": "claude_code_session", "id": "r", "via": via}]}
    assert ct.session_facts(jsonl([derived("fork"), asks(), copied, new]), "claude-code") == {"harness_version": "2.1.0"}  # --fork-session
    for via in ("compact", "clear", "subprocess"):                                      # these copy nothing
        assert ct.session_facts(jsonl([derived(via), asks(), copied, new]), "claude-code")["usage"] == tokens(1001, 0, 0, 7)


def codex(*totals, **meta):
    rows = [{"type": "session_meta", "timestamp": "2026-01-02T09:00:00Z", "payload": {"id": "x", "cli_version": "0.140.0", **meta}},
            {"type": "response_item", "timestamp": "2026-01-02T10:00:00Z", "payload": {"type": "message", "role": "user", "content": "hi"}}]
    for t in totals:
        u = t and dict(zip(("input_tokens", "cached_input_tokens", "cache_write_input_tokens", "output_tokens"), t))
        rows.append({"type": "event_msg", "timestamp": "2026-01-02T10:00:30Z", "payload": {"type": "token_count", "info": u and {"total_token_usage": u}}})
    return rows + [{"type": "response_item", "timestamp": "2026-01-02T10:00:20.500Z", "payload": {"type": "message", "role": "assistant", "content": "ok"}}]


def test_codex_total_with_the_cached_part_taken_out(tmp_path):
    head = head_of(session(tmp_path, codex(None, (100, 40, 0, 10), (300, 180, 20, 25), None)))
    assert head["usage"] == tokens(100, 180, 20, 25)
    assert head["duration_ms"] == 20_500 and head["harness_version"] == "0.140.0"
    assert "subagents" not in head  # nothing in the log says


def test_codex_totals_that_cannot_be_trusted():
    fork = ct.session_facts(jsonl(codex((300, 180, 0, 25), forked_from_id="y")), "codex")
    assert fork == {"harness_version": "0.140.0"}  # its total starts from the other session's
    assert "usage" not in ct.session_facts(jsonl(codex((300, 0, 0, 25), (100, 0, 0, 5))), "codex")  # it fell
    assert "usage" not in ct.session_facts(jsonl(codex((100, 90, 20, 5))), "codex")                 # the parts pass the whole
    assert "usage" not in ct.session_facts(jsonl(codex()), "codex")


def test_the_header_is_kept_when_a_trace_is_read_again(tmp_path):
    rows = [asks("mail jane@acme.io"), said("m1", (1, 0, 0, 2), block=agent_call("t1")), agent_back("t1", "a1"), said("m2", (123456789, 0, 0, 2))]
    text = ct.prep(session(tmp_path, rows, a1=[asks(), said("n1", (10, 20, 30, 40))]), use_model=False)[0]
    head = json.loads(text.split("\n")[0])
    facts = {k: head[k] for k in ("harness_version", "usage", "subagents", "duration_ms")}
    assert ct.session_facts(text, "claude-code") == facts and ct.scan_secrets(text) == []
    again, msgs = ct.drop_pictures(text)
    assert facts.items() <= json.loads(again.split("\n")[0]).items()
    bare = ct.to_sts("claude-code", "claude-x", msgs)
    assert ct.session_facts(bare, "claude-code") == {}
    assert ct.msgs_sha(ct.detect_and_convert(text)[2]) == ct.msgs_sha(ct.detect_and_convert(bare)[2])  # still the same trace


@pytest.mark.parametrize("sent", [
    {"usage": {"input_tokens": 1}}, {"usage": tokens(1, 2, 3, -4)}, {"usage": tokens(1, 2, 3, True)}, {"usage": tokens(1, 2, 3, "jane@acme.io")},
    {"usage": [1]}, {"subagents": 3}, {"subagents": {"count": "3"}}, {"duration_ms": -1}, {"duration_ms": 1.5}, {"duration_ms": None},
    {"harness_version": "jane@acme.io"}, {"harness_version": 2}, {"harness_version": "2.1.0 <script>"}, {"cwd": "/Users/jane"}])
def test_a_header_someone_sends_keeps_only_what_it_should_hold(sent):
    assert ct.session_facts(jsonl([{"type": "session", "harness": "codex", **sent}, {"type": "message", "message": {"role": "user", "content": "x"}}]), "codex") == {}


@pytest.mark.parametrize("row", [
    {"type": "assistant", "uuid": "1", "timestamp": 5, "message": {"id": ["m"], "usage": "none"}},
    {"type": "assistant", "uuid": "1", "timestamp": "0001-01-01T00:00:00", "message": {"id": {}, "usage": {"input_tokens": {}}}},
    {"type": "session_meta", "payload": []}, {"type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": {"input_tokens": "9"}}}},
    {"type": "assistant", "message": "text"}])
def test_odd_rows_do_not_stop_it(row):
    for harness in ("claude-code", "codex"):
        assert "usage" not in ct.session_facts(jsonl([row, row]), harness)


def test_agents_whose_logs_are_not_read_yet_get_nothing(tmp_path):
    p = tmp_path / "pi.jsonl"
    p.write_text(jsonl([{"type": "session", "version": 3, "id": "x", "cwd": "/Users/jane/p", "timestamp": "2026-01-02T10:00:00Z"},
                        {"type": "message", "message": {"role": "user", "content": "hi"}}]))
    assert set(head_of(str(p))) == {"type", "harness", "id"}
