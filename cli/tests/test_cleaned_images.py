"""A cleaned file is the user's edited copy, not a session to convert again."""
import base64, json
import pytest
import commontraces as ct


PNG = base64.b64encode(b"\x89PNG\r\n\x1a\nexample picture").decode()
HEAD = '{ "type":"session", "harness":"pi", "id":"keep", "extra":42 }\r\n'
REPLY = '{"type":"message", "message":{"role":"assistant", "content":"edited reply"}}\r\n'


def cleaned(tmp_path, name, pictures):
    path = tmp_path / (name + ".cleaned.jsonl")
    m = {"role": "user", "content": "edited request\u2028" + " ".join(f"[image {i+1}]" for i in range(pictures))}
    if pictures:
        m["attachments"] = [{"type": "image/png", "data": PNG}] * pictures
    text = HEAD + json.dumps({"type": "message", "message": m, "edited": True}, ensure_ascii=False) + "\r\n" + REPLY
    path.write_bytes(text.encode())
    return path


@pytest.fixture
def sent(monkeypatch):
    bodies = []

    def call(site, method, path, body, token, **kw):
        if path == "/api/upload":
            return None
        assert path == "/api/draft"
        bodies.append(body["content"])
        return {"id": "one", "review_url": "/item/one"}

    monkeypatch.setattr(ct, "call", call)
    monkeypatch.setattr(ct, "token_of", lambda *a: "test")
    monkeypatch.setattr(ct, "discover", lambda *a, **kw: [])
    return bodies


def test_no_images_on_edited_copies(tmp_path, sent, monkeypatch, capsys):
    side = cleaned(tmp_path, "side", 1)
    bare, _ = ct.pictures_out(side.read_text(encoding="utf-8"), str(side))
    side.write_bytes(bare.encode())
    inline = cleaned(tmp_path, "inline", 2)
    plain = cleaned(tmp_path, "plain", 0)
    files = [side, inline, plain, tmp_path / "side.images" / "1.png"]
    before = [p.read_bytes() for p in files]
    with monkeypatch.context() as patch:
        patch.setattr(ct, "pictures_in", lambda *a: pytest.fail("read pictures with --no-images"))
        assert ct.main(["upload", str(side), str(inline), str(plain), "--yes", "--no-images", "--json"]) == 0
    results = json.loads(capsys.readouterr().out)
    assert len(results) == len(sent) == 3
    assert all(r["uploaded"] and not r["images"] and not r["image_dir"] for r in results)
    assert [p.read_bytes() for p in files] == before
    for body in sent:
        assert PNG not in body and "attachments" not in body and "1.png" not in body
        assert "data:image/" not in body.lower()
        assert not ct.attachments(ct.detect_and_convert(body)[2])
    assert sent[1].startswith(HEAD) and sent[1].endswith(REPLY) and sent[2] == before[2].decode()
    assert sent[1].count("\r\n") == 3
    row = json.loads(sent[1].split("\n")[1])
    note = "[image left out: pictures are turned off]"
    assert row["edited"] and row["message"]["content"] == f"edited request\u2028{note} {note}"
    assert ct.main(["upload", str(side), "--yes", "--json"]) == 0 and PNG in sent[-1]
    files[-1].unlink()
    assert ct.main(["upload", str(side), "--yes", "--json"]) == 0 and PNG not in sent[-1]


def test_no_images_in_storage_upload(tmp_path, sent, monkeypatch):
    def call(site, method, path, body, token, **kw):
        if path == "/api/upload":
            return {"key": "one"}
        assert body["key"] == "one" and "content" not in body
        return {"id": "one", "review_url": "/item/one"}
    monkeypatch.setattr(ct, "call", call)
    monkeypatch.setattr(ct, "send_file", lambda up, data: sent.append(data))
    path = cleaned(tmp_path, "inline", 1)
    assert ct.main(["upload", str(path), "--yes", "--no-images", "--json"]) == 0
    assert len(sent) == 1 and PNG.encode() not in sent[0] and b'"attachments"' not in sent[0]


def test_preserve_empty_attachment_list():
    text = HEAD + '{ "type": "message", "message": {"role":"user", "content":"text", "attachments":[]} }\r\n' + REPLY
    assert ct.pictures_off(text) == text


@pytest.mark.parametrize("bad", [json.dumps({"type": "message", "message": {"extra": {"data": PNG}}}),
                                 '{"message":', '[]', '{"type":"message","message":{"attachments":42}}',
                                 '{"type":"message","message":{"attachments":[]},"message":{}}',
                                 '{"type":"message","message":{"attachments":[{"type":"text/plain"}]}}',
                                 '{"type":"message","message":{"content":"data:image/png"}}',
                                 '{"type":"message","message":{"extra":{"type":"image/png","data":"AAAA"}}}',
                                 '{"type":"message","message":{"inlineData":{"mimeType":"image/png","data":"AAAA"}}}',
                                 '{"type":"message","message":{"extra":{"attachments":[]}}}',
                                 '{"type":"message","message":{"content":"DATA:image/svg+xml,%3Csvg%3E"}}',
                                 '{"type":"message","message":{"content":"data:image/png;base64,AAAA"}}'])
def test_uncertain_picture_is_not_sent(tmp_path, sent, capsys, bad):
    path = cleaned(tmp_path, "bad", 1)
    path.write_bytes(path.read_bytes() + bad.encode())
    assert ct.main(["upload", str(path), "--yes", "--no-images", "--json"]) == 1
    assert "line 4" in json.loads(capsys.readouterr().out)["error"] and not sent


def test_no_images_prep_does_not_edit_the_file(tmp_path, capsys):
    path = cleaned(tmp_path, "inline", 1)
    original = path.read_bytes()
    assert ct.main(["prep", str(path), "--json", "--no-images"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["images"] == 0 and info["left_out"] == 1 and info["image_dir"] is None
    assert path.read_bytes() == original and ct.prepare(str(path))["images"] == 1


def test_no_images_on_an_original_session(tmp_path, sent):
    path = tmp_path / "raw.jsonl"
    path.write_bytes(cleaned(tmp_path, "inline", 1).read_bytes())
    assert ct.main(["upload", str(path), "--yes", "--no-images", "--no-model", "--json"]) == 0
    assert len(sent) == 1 and PNG not in sent[0] and "attachments" not in sent[0]


# Only the headers matter here. Leave enough bytes to distinguish a payload
# from documentation that mentions the first few base64 characters.
HEADERS = [b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", b"\xff\xd8\xff\xe0\0\x10JFIF\0",
           b"GIF87a\1\0\1\0\0\0\0,", b"GIF89a\1\0\1\0\0\0\0,", b"RIFF\x18\0\0\0WEBPVP8L"]


def encoded(header, before=b""):
    return base64.b64encode(before + header + bytes(48)).decode()


def trace(**fields):
    message = {"role": "assistant", "content": "done", **fields}
    return HEAD + json.dumps({"type": "message", "message": message}) + "\n"


@pytest.mark.parametrize("header", HEADERS)
@pytest.mark.parametrize("before", [b"", b"x", b"yz"])
def test_picture_in_text(header, before):
    picture = encoded(header, before)
    wrapped = " \t\r\n".join(picture[i:i+3] for i in range(0, len(picture), 3))
    for value in (picture, wrapped, picture.replace("/", "_").replace("+", "-")):
        with pytest.raises(SystemExit, match="line 2"):
            ct.pictures_off(trace(content="output=" + value + " (end)"))


def test_pictures_in_tool_text_and_chunks():
    picture = encoded(HEADERS[0])
    chunks = [picture[:4], picture[4:10], picture[10:]]
    escaped = json.dumps({"result": "text: " + picture}).replace("iV", r"\u0069V")
    for text in (trace(role="tool", content="result: " + picture),
                 trace(content="log: " + PNG + " (damaged chunk)"),
                 trace(toolCalls=[{"function": {"arguments": json.dumps({"nested": escaped})}}]),
                 trace(reasoningContent=json.dumps({"fragments": chunks})),
                 trace(content="log: " + escaped + " after"),
                 trace(content="log: " + r"\n".join(chunks)),
                 trace(content='[ "' + '" , "'.join(chunks) + '" ]'),
                 trace(content=json.dumps(["data:", "image/png;base64,short"])),
                 trace(extra=chunks), trace(extra={"preview " + picture: 1}),
                 trace(content="a" * 65534 + picture + " tail"),
                 trace(content=json.dumps({"image": r"data:image\/png;base64,example"}))):
        with pytest.raises(SystemExit):
            ct.pictures_off(text)


def test_picture_check_does_not_rewrite_text():
    for value in ("iVBORw0KGgo", "JPEG starts with /9j/ and GIF with R0lGODlh.",
                  "GIF R0lGODlh is the gif header in base64", "Here /9j/ is for JPEG images as a header",
                  "iVBORw0KGgo is the PNG signature in base64.", "print('UklGR')",
                  "eyJhbGciOiJub25lIn0.eyJleHAiOjB9.bm90YXNpZ25hdHVyZQ",
                  base64.b64encode(b"not an image" * 1000).decode(),
                  "example: " + encoded(b"RIFF\x18\0\0\0WAVEfmt "),
                  "a" * 1000000, json.dumps({"ordinary": ["a", "b"]})):
        text = trace(content=value)
        assert ct.pictures_off(text) == text


def test_picture_check_has_a_limit(monkeypatch):
    monkeypatch.setattr(ct, "MAX_UPLOAD", 1024)
    with pytest.raises(SystemExit):
        ct.pictures_off(trace(content="A" * 1024))
    with pytest.raises(SystemExit):
        ct.pictures_off(trace(content="文" * 400).replace(r"\u6587", "文"))
    monkeypatch.undo()
    inner = "plain"
    for _ in range(7):
        inner = json.dumps({"nested": inner})
    with pytest.raises(SystemExit):
        ct.pictures_off(trace(content=inner))
    with pytest.raises(SystemExit):
        ct.pictures_off(trace(content="/Y/" * 5000))


@pytest.mark.parametrize("stored", [False, True])
@pytest.mark.parametrize("clean", [False, True])
def test_no_images_before_either_upload(tmp_path, sent, monkeypatch, capsys, stored, clean):
    calls = []
    def call(site, method, path, body, token, **kw):
        calls.append(path)
        if path == "/api/upload":
            return {"key": "one"} if stored else None
        if not stored:
            sent.append(body["content"].encode())
        return {"id": "one", "review_url": "/item/one"}
    monkeypatch.setattr(ct, "call", call)
    monkeypatch.setattr(ct, "send_file", lambda up, data: sent.append(data))
    path = tmp_path / ("one.cleaned.jsonl" if clean else "one.jsonl")
    picture = encoded(HEADERS[0])
    args = ["upload", str(path), "--no-images", "--yes", "--json", "--no-model"]
    bad = trace(role="user", content="result: " + picture + " complete") + REPLY
    path.write_bytes(bad.encode())
    assert ct.main(args) == 1
    assert not calls and not sent and path.read_bytes() == bad.encode()
    capsys.readouterr()
    good = trace(role="user", content="request [image 1]", attachments=[{"type": "image/png", "data": picture}]) + REPLY
    path.write_bytes(good.encode())
    assert ct.main(args) == 0
    assert path.read_bytes() == good.encode() and len(sent) == 1
    assert picture.encode() not in sent[0] and b'"attachments"' not in sent[0] and b'data:image/' not in sent[0].lower()


@pytest.mark.parametrize("field", ["title", "notes"])
def test_no_image_in_metadata(field, monkeypatch):
    monkeypatch.setattr(ct, "KEEP_IMAGES", False)
    monkeypatch.setattr(ct, "call", lambda *a, **kw: pytest.fail("request before picture check"))
    values = {"title": "test", "notes": ""}
    values[field] = json.dumps({"result": "shown: " + encoded(HEADERS[1])})
    with pytest.raises(SystemExit, match="title or notes"):
        ct.upload_draft("site", "test", trace(), **values)


def test_png_with_complete_chunks():
    import struct, zlib

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(bytes(4)))
           + chunk(b"IEND", b""))
    with pytest.raises(SystemExit):
        ct.pictures_off(trace(content="printed: " + base64.b64encode(png).decode() + " (end)"))
