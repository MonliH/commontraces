import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import commontraces as ct

FAKE = {
 "anthropic": "sk-ant-api03-" + "Ab3dEf9hIj2kLm5nOp8qRs1tUv4wXy7z_AbCdEf",
 "openai": "sk-proj-" + "Q9x2LmN4pR7sT1vW3yZ5aB8cD0eF6gH2jK4",
 "github": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
 "aws": "AKIA" + "IOSFODNN7EXAMPL3",
 "hf": "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
}

def test_secrets_redacted_and_stable():
    text = " ".join(FAKE.values()) + " again " + FAKE["github"]
    r = ct.Redactor(); out = r.apply_rules(text)
    for v in FAKE.values(): assert v not in out
    assert out.count("[GITHUB_TOKEN_1]") == 2
    assert ct.scan_secrets(out) == []
    assert ct.scan_secrets(text)

def test_assignment_and_url_password():
    t = 'OPENAI_API_KEY="Zx81kq0LmPq2Ws9EdC4rFv7Tg" and postgres://bob:hunter2pass@db.internal:5432/x'
    out = ct.Redactor().apply_rules(t)
    assert "Zx81kq0LmPq2Ws9EdC4rFv7Tg" not in out and "hunter2pass" not in out
    # low entropy / plain words are left alone
    assert ct.Redactor().apply_rules("max_tokens = tokenizer_config_value") == "max_tokens = tokenizer_config_value"

def test_pii():
    t = "mail jane.doe@acme.io or call +1 415-555-0134 from 52.14.200.7 at /Users/jane/code, 127.0.0.1, v1.2.3.4, test@example.com, /home/ubuntu/x"
    out = ct.Redactor().apply_rules(t)
    assert "jane.doe@acme.io" not in out and "415-555-0134" not in out and "52.14.200.7" not in out
    assert "/Users/[USER_1]/code" in out
    assert "127.0.0.1" in out and "1.2.3.4" in out and "test@example.com" in out and "/home/ubuntu/x" in out

def test_card_luhn():
    out = ct.Redactor().apply_rules("card 4111 1111 1111 1111 and id 1234567890123")
    assert "4111" not in out and "1234567890123" in out

def test_json_stays_valid():
    line = json.dumps({"a": "key " + FAKE["openai"] + " at C:\\Users\\jane\\x and jane@acme.io"})
    out = ct.Redactor().apply_rules(line)
    d = json.loads(out)
    assert "jane" not in out and FAKE["openai"] not in d["a"]

def test_claude_code_import():
    rows = [
      {"type":"user","sessionId":"s","uuid":"1","cwd":"/Users/jane/p","message":{"role":"user","content":"fix the bug"}},
      {"type":"assistant","sessionId":"s","uuid":"2","message":{"id":"m1","model":"claude-x","role":"assistant","content":[{"type":"thinking","thinking":"hmm"}]}},
      {"type":"assistant","sessionId":"s","uuid":"3","message":{"id":"m1","model":"claude-x","role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"ls"}}]}},
      {"type":"user","sessionId":"s","uuid":"4","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"a.py"}]}},
      {"type":"assistant","sessionId":"s","uuid":"5","message":{"id":"m2","model":"claude-x","role":"assistant","content":[{"type":"text","text":"done"}]}},
    ]
    h, model, msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in rows))
    assert h == "claude-code" and model == "claude-x"
    assert [m["role"] for m in msgs] == ["user","assistant","tool","assistant"]
    assert msgs[1]["reasoningContent"] == "hmm" and msgs[1]["toolCalls"][0]["function"]["name"] == "Bash"
    sts = ct.to_sts(h, model, msgs)
    assert "/Users/jane" not in sts  # cwd dropped

def test_codex_import():
    rows = [
      {"type":"session_meta","payload":{"id":"x","cwd":"/home/jane"}},
      {"type":"turn_context","payload":{"model":"gpt-x"}},
      {"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}},
      {"type":"response_item","payload":{"type":"reasoning","summary":[{"type":"summary_text","text":"think"}]}},
      {"type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"cmd\":[\"ls\"]}","call_id":"c1"}},
      {"type":"response_item","payload":{"type":"function_call_output","call_id":"c1","output":"{\"output\":\"a\"}"}},
      {"type":"event_msg","payload":{"type":"agent_message","message":"dup"}},
      {"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}},
    ]
    h, model, msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in rows))
    assert h == "codex" and model == "gpt-x"
    assert [m["role"] for m in msgs] == ["user","assistant","tool","assistant"]
    assert msgs[1]["toolCalls"][0]["id"] == "c1"

def test_gemini_and_openai():
    g = {"messages":[{"type":"user","content":"q"},{"type":"gemini","content":"a","model":"gemini-x","toolCalls":[{"id":"1","name":"ls","args":{},"result":[{"functionResponse":{"response":{"output":"f"}}}]}]}]}
    h, model, msgs = ct.detect_and_convert(json.dumps(g))
    assert h == "gemini-cli" and msgs[-1]["content"] == "f"
    o = {"messages":[{"role":"user","content":"q"},{"role":"assistant","content":None,"tool_calls":[{"id":"1","function":{"name":"f","arguments":"{}"}}]},{"role":"tool","tool_call_id":"1","content":"r"}]}
    h, _, msgs = ct.detect_and_convert(json.dumps(o))
    assert h == "openai-messages" and msgs[2]["toolCallId"] == "1"

def test_sts_roundtrip():
    s = ct.to_sts("my-agent", None, [{"role":"user","content":"x"}])
    h, _, msgs = ct.detect_and_convert(s)
    assert h == "my-agent" and msgs[0]["content"] == "x"

def test_web_tokens():
    t = json.dumps({"o": 'HTTP/1.1 200\nset-cookie: session=a8Fk2LmQ9zXr4TbV7pWc1; Path=/\n'
                         'https://b.s3.amazonaws.com/x?X-Amz-Expires=60&X-Amz-Signature=9f8e7d6c5b4a39281706f5e4d3c2b1a0&y=1\n'
                         '<meta name="csrf-token" content="Zq7Lp2Xk9Wm4Rt8Vb3Nc6Yh1">'})
    out = ct.Redactor().apply_rules(t)
    for v in ("a8Fk2LmQ9zXr4TbV7pWc1", "9f8e7d6c5b4a39281706f5e4d3c2b1a0", "Zq7Lp2Xk9Wm4Rt8Vb3Nc6Yh1"):
        assert v not in out
    json.loads(out)

def test_boilerplate_stripped_and_model_kept():
    rows = [{"type":"user","sessionId":"s","uuid":"1","message":{"role":"user","content":"<system-reminder>CLAUDE.md says secret stuff</system-reminder>\nfix it"}},
            {"type":"user","sessionId":"s","uuid":"2","message":{"role":"user","content":[{"type":"text","text":"<system-reminder>only this</system-reminder>"}]}},
            {"type":"assistant","sessionId":"s","uuid":"3","message":{"id":"m","model":"claude-x","role":"assistant","content":[{"type":"text","text":"ok"}]}}]
    h, model, msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in rows))
    assert [m["content"] for m in msgs] == ["fix it", "ok"]
    h2, model2, _ = ct.detect_and_convert(ct.to_sts(h, model, msgs))
    assert (h2, model2) == ("claude-code", "claude-x")
    codex = [{"type":"response_item","payload":{"type":"message","role":"developer","content":[{"type":"input_text","text":"system prompt"}]}},
             {"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"<environment_context>cwd</environment_context>"}]}},
             {"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"do x"}]}},
             {"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}}]
    _, _, msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in codex))
    assert [m["content"] for m in msgs] == ["do x", "done"]

def test_more_harnesses():
    cline = [{"role":"user","content":[{"type":"text","text":"<task>fix it</task>"},{"type":"text","text":"<environment_details>cwd /home/jane</environment_details>"}]},
             {"role":"assistant","content":[{"type":"text","text":"reading"},{"type":"tool_use","id":"t1","name":"read_file","input":{"path":"a.py"}}]},
             {"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"print(1)"}]}]
    h, _, msgs = ct.detect_and_convert(json.dumps(cline))
    assert h == "cline" and [m["role"] for m in msgs] == ["user","assistant","tool"] and "jane" not in json.dumps(msgs)
    cont = {"sessionId":"x","title":"t","history":[{"message":{"role":"user","content":"q"}},{"message":{"role":"thinking","content":"hm"}},
            {"message":{"role":"assistant","content":"","toolCalls":[{"id":"1","type":"function","function":{"name":"ls","arguments":"{}"}}]}},
            {"message":{"role":"tool","content":"f","toolCallId":"1"}}]}
    h, _, msgs = ct.detect_and_convert(json.dumps(cont))
    assert h == "continue" and msgs[1]["reasoningContent"] == "hm" and msgs[2]["toolCallId"] == "1"
    cop = [{"type":"session.start","data":{}},{"type":"user.message","data":{"content":"q"}},
           {"type":"assistant.message","data":{"content":"","model":"m","toolRequests":[{"toolCallId":"1","name":"bash","arguments":{"c":"ls"}}]}},
           {"type":"tool.execution_complete","data":{"toolCallId":"1","result":{"content":"f"}}},
           {"type":"assistant.message","data":{"content":"done"}}]
    h, model, msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in cop))
    assert h == "copilot-cli" and model == "m" and [m["role"] for m in msgs] == ["user","assistant","tool","assistant"]
    qwen = [{"uuid":"1","sessionId":"s","type":"user","message":{"role":"user","parts":[{"text":"q"}]}},
            {"uuid":"2","sessionId":"s","type":"assistant","model":"qwen","message":{"role":"model","parts":[{"text":"hm","thought":True},{"functionCall":{"id":"1","name":"ls","args":{}}}]}},
            {"uuid":"3","sessionId":"s","type":"tool_result","message":{"role":"user","parts":[{"functionResponse":{"id":"1","name":"ls","response":{"output":"f"}}}]}}]
    h, model, msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in qwen))
    assert h == "qwen-code" and [m["role"] for m in msgs] == ["user","assistant","tool"] and msgs[2]["content"] == "f"
    gem = [{"sessionId":"s","projectHash":"p","startTime":"t"},{"id":"a","type":"user","content":"q"},
           {"id":"b","type":"gemini","content":"draft","model":"g"},{"$patch":{"id":"b","content":"final"}}]
    h, _, msgs = ct.detect_and_convert("\n".join(json.dumps(r) for r in gem))
    assert h == "gemini-cli" and msgs[-1]["content"] == "final"


def test_structured_redaction_keeps_json_valid():
    # On the raw JSON text "\n@app.route" looked like an email starting at the
    # "n" of the escape, and a key right after "\n" had no word boundary.
    key = "sk-ant-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3"
    msg = {"role": "assistant", "content": f"\n@app.route('/x')\ndef x(): pass\n{key}\nmail jane.doe@acme.io"}
    raw = json.dumps({"type": "message", "message": msg}) + "\n"
    assert ct.scan_secrets(raw), "the gate has to see a key that follows an escape"
    out = ct.Redactor().apply_structured(raw)
    row = json.loads(out)  # still valid JSON
    text = row["message"]["content"]
    assert "@app.route" in text and key not in text and "jane.doe" not in text
    assert ct.scan_secrets(out) == []


def test_decimals_are_not_cards():
    r = ct.Redactor()
    assert r.apply_rules("loss 0.4111111111111111 and x=3.14") == "loss 0.4111111111111111 and x=3.14"
    assert "[CARD_1]" in r.apply_rules("card 4111 1111 1111 1111.")


def test_secret_in_a_json_key_value_pair():
    # {"api_key": "..."}: the key name is what marks the value as a secret.
    val = "Zq8xR2vT7mK4pL9sW3nB6cY1"
    raw = json.dumps({"config": {"api_key": val, "password": val + "x"}}, indent=2)
    assert ct.scan_secrets(raw)
    out = ct.Redactor().apply_structured(raw)
    assert val not in out and json.loads(out)["config"]["api_key"].startswith("[SECRET_")
    assert ct.scan_secrets(out) == []


def test_go_escaped_tool_arguments():
    # Antigravity's tool calls are written by Go's encoding/json, which escapes <, > and &
    # as \u003c, \u003e and \u0026. Read raw, a key after one of those is glued to the "e"
    # of "u003e", so no \b rule sees it, and a placeholder put through an escape breaks the JSON.
    html = f'<code>{FAKE["anthropic"]}</code><span>{FAKE["hf"]}</span><p>jane.doe@acme.io</p><b>Holloway</b> & Partners'
    go = json.dumps({"Content": html}, separators=(",", ":")).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    rows = [{"type": "session", "harness": "antigravity", "id": "x"},
            {"type": "message", "message": {"role": "assistant", "content": "", "toolCalls": [
                {"id": "c1", "function": {"name": "write_file", "arguments": go}}]}}]
    text = "\n".join(json.dumps(r) for r in rows) + "\n"
    assert ct.scan_secrets(text)  # the server gate sees them
    r = ct.Redactor()
    out = r.apply_structured(text)
    assert FAKE["anthropic"] not in out and FAKE["hf"] not in out and "jane.doe@acme.io" not in out
    assert ct.scan_secrets(out) == []
    args = json.loads(out.splitlines()[1])["message"]["toolCalls"][0]["function"]["arguments"]
    assert "\\u003ccode\\u003e" in args  # written back the way Go wrote it
    assert json.loads(args)["Content"].endswith("<b>Holloway</b> & Partners")
    out = r.apply_values(out, [("Holloway", "PERSON")], "privacy-filter")
    args = json.loads(out.splitlines()[1])["message"]["toolCalls"][0]["function"]["arguments"]
    assert "Holloway" not in args and json.loads(args)["Content"].endswith("<b>[PERSON_1]</b> & Partners")
    # a model flag of "u0026" can no longer land inside an escape
    out = ct.Redactor().apply_values(text, [("u0026", "USER")], "privacy-filter")
    json.loads(json.loads(out.splitlines()[1])["message"]["toolCalls"][0]["function"]["arguments"])
