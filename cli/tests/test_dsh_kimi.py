"""DeepSeek Harness (.jsonl.zstd v4 event log) and Kimi Code (wire.jsonl) sessions."""
import builtins
import json
import pathlib
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import commontraces as ct  # noqa: E402


def _rows(rows):
    return "\n".join(json.dumps(r, ensure_ascii=False) for r in rows)


def _compress(data: bytes) -> bytes:
    try:
        from compression import zstd
        return zstd.compress(data)
    except ImportError:
        pass
    try:
        import zstandard
        return zstandard.ZstdCompressor().compress(data)
    except ImportError:
        pass
    if shutil.which("zstd"):
        return subprocess.run(["zstd"], input=data, capture_output=True, check=True).stdout
    pytest.skip("no zstd compressor here (Python 3.14+, zstandard or zstd)")


# ---------------------------------------------------------------------------
# DeepSeek Harness
# ---------------------------------------------------------------------------

def dsh_rows():
    return [
        {"type": "session", "version": 4, "id": "s1", "cwd": "D:\\work\\proj", "delegationDepth": 0},
        {"type": "system/message", "seq": 1, "data": {"message": {"role": "system", "content": [{"type": "text", "text": "SYSTEM PROMPT"}]}}},
        {"type": "user/message", "seq": 2, "data": {"role": "user", "source": {"kind": "runtime-context"},
                                                    "content": [{"type": "text", "text": "ctx"}]}},
        {"type": "user/message", "seq": 3, "data": {"role": "user", "source": {"kind": "user"},
                                                    "content": [{"type": "text", "text": "修一下 bug"}]}},
        {"type": "request/context", "seq": 4, "data": {"provider": "p", "model": "deepseek-v4"}},
        {"type": "assistant/message", "seq": 5, "data": {"message": {
            "role": "assistant", "source": {"kind": "model", "model": "deepseek-v4"},
            "content": [{"type": "reasoning", "text": "看一下文件"},
                        {"type": "text", "text": "我先读一下"},
                        {"type": "tool-call", "id": "c1", "name": "read", "arguments": '{"path": "a.py"}'}]}}},
        # tool/call repeats the call already on the assistant message: it must not be added again
        {"type": "tool/call", "seq": 6, "data": {"callId": "c1", "name": "read", "arguments": '{"path": "a.py"}'}},
        {"type": "tool/result", "seq": 7, "data": {"message": {
            "role": "tool", "toolCallId": "c1", "source": {"kind": "tool", "callId": "c1"},
            "content": [{"type": "text", "text": "print(1)"}]}}},
    ]


def test_dsh_reads_messages_tools_reasoning_and_model():
    h, model, msgs = ct.detect_and_convert(_rows(dsh_rows()))
    assert h == "dsh" and model == "deepseek-v4"
    assert [m["role"] for m in msgs] == ["user", "assistant", "tool"]
    assert msgs[0]["content"] == "修一下 bug"
    assert msgs[1]["reasoningContent"] == "看一下文件" and msgs[1]["content"] == "我先读一下"
    assert msgs[1]["toolCalls"] == [{"id": "c1", "function": {"name": "read", "arguments": '{"path": "a.py"}'}}]
    assert msgs[2]["toolCallId"] == "c1" and msgs[2]["content"] == "print(1)"
    # converting to STS and back gives the same messages (the site re-parses what we send)
    assert ct.msgs_sha(ct.detect_and_convert(ct.to_sts(h, model, msgs))[2]) == ct.msgs_sha(msgs)


def test_dsh_compaction_replaces_its_seq_span_with_the_checkpoint():
    u = lambda seq, text, src="user": {"type": "user/message", "seq": seq,
                                       "data": {"role": "user", "source": {"kind": src},
                                                "content": [{"type": "text", "text": text}]}}
    rows = [{"type": "session", "version": 4, "id": "s1"},
            u(1, "keep before"), u(2, "replaced one"), u(3, "replaced two"), u(4, "keep after"),
            {"type": "compaction/summary", "seq": 8, "data": {"summary": [{"type": "text", "text": "summary text"}]}},
            u(9, "<compacted-summary>", "compact-checkpoint"),
            u(10, "at the end")]
    rows[6]["surfaceOp"] = {"op": "replace", "startSeq": 2, "endSeq": 3}
    rows[6]["data"]["content"].append({"type": "text", "text": "summary text"})
    h, _, msgs = ct.detect_and_convert(_rows(rows))
    texts = [m["content"] for m in msgs]
    assert h == "dsh"
    assert texts == ["keep before", "<compacted-summary>\nsummary text", "keep after", "at the end"]


# ---------------------------------------------------------------------------
# Kimi Code
# ---------------------------------------------------------------------------

def kimi_rows():
    return [
        {"type": "metadata", "protocol_version": "1.5"},
        {"type": "profile.bind", "modelAlias": "kimi-code/k3.2", "systemPrompt": "SYSTEM PROMPT"},
        {"type": "context.append_message", "message": {"role": "user", "origin": {"kind": "injection"},
                                                       "content": [{"type": "text", "text": "injected"}]}},
        {"type": "context.append_message", "message": {"role": "user", "origin": {"kind": "user"},
                                                       "content": [{"type": "text", "text": "加个测试"}]}},
        {"type": "context.append_loop_event", "event": {"type": "step.begin", "uuid": "s1", "turnId": "0", "step": 1}},
        {"type": "context.append_loop_event", "event": {"type": "content.part", "uuid": "p1", "stepUuid": "s1",
                                                       "part": {"type": "think", "think": "先找文件"}}},
        {"type": "context.append_loop_event", "event": {"type": "content.part", "uuid": "p2", "stepUuid": "s1",
                                                       "part": {"type": "text", "text": "看一下"}}},
        {"type": "context.append_loop_event", "event": {"type": "tool.call", "uuid": "t1", "stepUuid": "s1",
                                                       "toolCallId": "tc1", "name": "Read", "args": {"path": "a.py"}}},
        {"type": "context.append_loop_event", "event": {"type": "tool.call", "uuid": "t2", "stepUuid": "s1",
                                                       "toolCallId": "tc2", "name": "Read", "args": {"path": "b.py"}}},
        {"type": "context.append_loop_event", "event": {"type": "tool.result", "toolCallId": "tc1",
                                                       "result": {"output": "aaa"}}},
        {"type": "context.append_loop_event", "event": {"type": "tool.result", "toolCallId": "tc2",
                                                       "result": {"isError": True, "output": "missing"}}},
        {"type": "context.append_loop_event", "event": {"type": "step.end", "uuid": "s1", "step": 1}},
        {"type": "context.append_loop_event", "event": {"type": "step.begin", "uuid": "s2", "turnId": "0", "step": 2}},
        {"type": "context.append_loop_event", "event": {"type": "content.part", "uuid": "p3", "stepUuid": "s2",
                                                       "part": {"type": "text", "text": "b.py 不存在"}}},
        {"type": "context.append_loop_event", "event": {"type": "step.end", "uuid": "s2", "step": 2}},
        {"type": "llm.request", "model": "k3.2", "turnStep": "1.1"},
    ]


def test_kimi_groups_each_step_before_its_tool_results_and_skips_injections():
    h, model, msgs = ct.detect_and_convert(_rows(kimi_rows()))
    assert h == "kimi-code" and model == "k3.2"
    assert [m["role"] for m in msgs] == ["user", "assistant", "tool", "tool", "assistant"]
    assert msgs[0]["content"] == "加个测试"
    assert msgs[1]["content"] == "看一下" and msgs[1]["reasoningContent"] == "先找文件"
    assert [c["id"] for c in msgs[1]["toolCalls"]] == ["tc1", "tc2"]
    assert msgs[1]["toolCalls"][0]["function"] == {"name": "Read", "arguments": '{"path": "a.py"}'}
    assert [m["toolCallId"] for m in msgs[2:4]] == ["tc1", "tc2"] and msgs[3]["content"] == "missing"
    assert msgs[4]["content"] == "b.py 不存在"
    assert ct.msgs_sha(ct.detect_and_convert(ct.to_sts(h, model, msgs))[2]) == ct.msgs_sha(msgs)


def test_kimi_keeps_compaction_summaries_and_real_shell_commands():
    rows = [
        {"type": "metadata", "protocol_version": "1.5"},
        {"type": "context.append_message", "message": {"role": "user", "origin": {"kind": "task"},
                                                       "content": [{"type": "text", "text": "<notification>bg done</notification>"}]}},
        {"type": "context.apply_compaction", "summary": "改了 a.py。"},
        {"type": "context.append_message", "message": {"role": "user", "origin": {"kind": "shell_command"},
                                                       "content": [{"type": "text", "text": "pytest"}]}},
        {"type": "context.append_loop_event", "event": {"type": "step.begin", "uuid": "x", "step": 1}},
        {"type": "context.append_loop_event", "event": {"type": "content.part", "uuid": "c", "stepUuid": "x",
                                                       "part": {"type": "text", "text": "ok"}}},
        {"type": "context.append_loop_event", "event": {"type": "step.end", "uuid": "x", "step": 1}},
    ]
    _, model, msgs = ct.detect_and_convert(_rows(rows))
    assert model is None and [m["role"] for m in msgs] == ["user", "user", "assistant"]
    assert "改了 a.py。" in msgs[0]["content"] and "<summary>" in msgs[0]["content"]
    assert msgs[1]["content"] == "pytest"


# ---------------------------------------------------------------------------
# Discovery, zstd reading, prep and folders on disk
# ---------------------------------------------------------------------------

def _make_machine(tmp_path, monkeypatch):
    dsh_home, kimi_home = tmp_path / "dsh", tmp_path / "kimi-code"
    main = dsh_home / "sessions" / "--D-work--" / "session-aaa" / "session.v4.jsonl.zstd"
    sub = dsh_home / "sessions" / "--D-work--" / "sub-uuid" / "session.v4.jsonl.zstd"
    for p in (main, sub):
        p.parent.mkdir(parents=True)
        p.write_bytes(_compress(_rows(dsh_rows()).encode("utf-8")))

    kdir = kimi_home / "sessions" / "wd_p_1234" / "session_bbb"
    (kdir / "agents" / "main").mkdir(parents=True)
    (kdir / "agents" / "agent-0").mkdir(parents=True)
    (kdir / "state.json").write_text(json.dumps({"id": "session_bbb", "cwd": "D:/work/kproj"}), encoding="utf-8")
    (kdir / "agents" / "main" / "wire.jsonl").write_text(_rows(kimi_rows()) + "\n", encoding="utf-8")
    (kdir / "agents" / "agent-0" / "wire.jsonl").write_text(_rows(kimi_rows()) + "\n", encoding="utf-8")

    monkeypatch.setattr(ct, "SQLITE_SOURCES", {})
    monkeypatch.setattr(ct, "SOURCES", {
        "dsh": [str(dsh_home / "sessions" / "*" / "*" / "session.v*.jsonl.zstd")],
        "kimi-code": [str(kimi_home / "sessions" / "*" / "*" / "agents" / "*" / "wire.jsonl")],
    })
    return str(main), str(sub), str(kdir / "agents" / "main" / "wire.jsonl")


def test_discover_finds_main_sessions_and_only_includes_subagents_with_all(tmp_path, monkeypatch):
    main, sub, km = _make_machine(tmp_path, monkeypatch)
    found = ct.discover()
    assert sorted(p for _, p, _ in found) == sorted([main, km])
    assert sorted(h for h, _, _ in found) == ["dsh", "kimi-code"]
    k_sub = str(pathlib.Path(km).parent.parent / "agent-0" / "wire.jsonl")
    all_found = [p for _, p, _ in ct.discover(include_subagents=True)]
    assert sorted(all_found) == sorted([main, sub, km, k_sub])
    assert ct.agent_matches("kimi-code", "kimi") and ct.agent_matches("dsh", "dsh")


def test_session_folder_reads_dsh_header_and_kimi_state(tmp_path, monkeypatch):
    main, _, km = _make_machine(tmp_path, monkeypatch)
    assert ct.session_folder(main) == "D:\\work\\proj"
    # state.json is enough: folder lookup doesn't even need to open wire.jsonl
    pathlib.Path(km).unlink()
    assert ct.session_folder(km) == "D:/work/kproj"


def test_prep_cleans_zstd_and_wire_into_sts(tmp_path, monkeypatch):
    monkeypatch.setenv("COMMONTRACES_GITLEAKS", "off")
    main, _, km = _make_machine(tmp_path, monkeypatch)
    for path, harness in ((main, "dsh"), (km, "kimi-code")):
        text, _, got_h = ct.prep(path, use_model=False)
        assert got_h == harness
        rt_h, _, msgs = ct.detect_and_convert(text)
        assert rt_h == harness and len(msgs) >= 3 and any(m["role"] == "assistant" for m in msgs)


def test_zstd_falls_back_to_the_binary_and_reports_oserror_without_one(tmp_path, monkeypatch):
    raw = _rows(dsh_rows()).encode("utf-8")
    p = tmp_path / "s.jsonl.zstd"
    p.write_bytes(_compress(raw))

    real_import = builtins.__import__

    def no_libs(name, *a, **kw):
        if name.startswith("compression") or name == "zstandard":
            raise ImportError(name)
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_libs)
    if shutil.which("zstd"):
        assert ct._read_session_text(str(p)) == raw.decode("utf-8")
    else:
        with pytest.raises(OSError):
            ct._read_session_text(str(p))
