"""copilot-chat: saved chat panel sessions in VS Code-family editors, at
User/workspaceStorage/<ws>/chatSessions/*.json - the editor's chat, not
copilot-cli's terminal agent."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import commontraces as ct

SESSION = {
    "version": 3,
    "sessionId": "s-1",
    "creationDate": 1700000000000,
    "lastMessageDate": 1700000200000,
    "requesterUsername": "someone",
    "responderUsername": "GitHub Copilot",
    "requests": [
        {  # out of timestamp order: conversion sorts by it
            "requestId": "r-2", "timestamp": 200, "isCanceled": False,
            "message": {"text": "and then?", "parts": []},
            "response": [{"value": "the second half"}],
            "result": {"metadata": {"modelMessageId": "m-2"}, "timings": {}},
        },
        {
            "requestId": "r-1", "timestamp": 100, "isCanceled": False,
            "message": {"text": "look at this file", "parts": []},
            "variableData": {"variables": [
                {"id": "v1", "kind": "file", "name": "main.py",
                 "value": {"uri": {"path": "/p/main.py"}, "range": [0, 40]}}]},
            "response": [
                {"value": "here is the first half"},
                {"kind": "inlineReference", "inlineReference": {"name": "main.py"}},
                {"kind": "toolInvocationSerialized", "toolCallId": "c1",
                 "toolId": "copilot_codebase",
                 "invocationMessage": {"value": "Searching codebase..."}},
                {"kind": "progressMessage", "content": "working..."},
            ],
            "result": {"metadata": {"modelMessageId": "m-1"}, "timings": {}},
        },
        {  # canceled requests are dropped entirely
            "requestId": "r-3", "timestamp": 300, "isCanceled": True,
            "message": {"text": "never answered", "parts": []},
            "response": [],
        },
    ],
}


def test_convert():
    msgs, model = ct.from_copilot_chat(SESSION)
    assert model is None  # sessions record no model name
    assert [m["role"] for m in msgs] == ["user", "assistant", "user", "assistant"]
    assert msgs[0]["content"] == "look at this file\n[context: main.py]"
    a1 = msgs[1]
    assert "the first half" in a1["content"]
    assert "[file: main.py]" in a1["content"]
    assert "working..." not in a1["content"]  # editor chrome is skipped
    assert a1["toolCalls"] == [{"id": "c1", "function": {
        "name": "copilot_codebase", "arguments": "Searching codebase..."}}]
    assert msgs[2]["content"] == "and then?"  # sorted by timestamp, not file order
    assert "never answered" not in [m["content"] for m in msgs]


def test_detect():
    harness, model, msgs = ct.detect_and_convert(json.dumps(SESSION))
    assert harness == "copilot-chat"
    assert model is None
    assert len(msgs) == 4


def test_empty_is_not_a_session():
    msgs, model = ct.from_copilot_chat({"requests": []})
    assert msgs == []


def test_canceled_only_is_not_a_session():
    msgs, _ = ct.from_copilot_chat({"requests": [
        {"requestId": "r", "timestamp": 1, "isCanceled": True,
         "message": {"text": "hi", "parts": []}, "response": []}]})
    assert msgs == []
