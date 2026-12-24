"""What a picture says beside what it shows is left out, and the picture stays the same."""
import base64
import json
import struct
import time
import zlib

import commontraces as ct
import pytest


def exif(way):
    """A camera's notes: which way up (0x0112), and a maker."""
    maker = b"SECRETCAM\0"
    return (b"Exif\0\0MM\0*" + struct.pack(">IH", 8, 2) + struct.pack(">HHII", 0x010f, 2, len(maker), 38)
            + struct.pack(">HHIHH", 0x0112, 3, 1, way, 0) + struct.pack(">I", 0) + maker)


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def seg(kind, data):
    return b"\xff" + bytes([kind]) + struct.pack(">H", len(data) + 2) + data


def png(*extra, tail=b""):
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)) + b"".join(extra)
            + chunk(b"IDAT", zlib.compress(b"\0\x7f")) + chunk(b"IEND", b"") + tail)


def jpeg(*extra, thumb=False, tail=b""):
    jfif = b"JFIF\0\1\1\0\0\1\0\1" + (b"\1\1SEC" if thumb else b"\0\0")
    return (b"\xff\xd8" + seg(0xe0, jfif) + b"".join(extra) + seg(0xee, b"Adobe\0d\0\0\0\0\0") + seg(0xdb, b"\0" * 65)
            + seg(0xda, b"\1\1\0\0\x3f\0") + b"\x12\xff\0\x34\xff\xd0\x56" + b"\xff\xd9" + tail)


def gif(*extra, tail=b""):
    return (b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x80, 0, 0) + b"\0\0\0\xff\xff\xff" + b"!\xff\x0bNETSCAPE2.0\3\1\0\0\0" + b"".join(extra)
            + b"!\xf9\4\0\0\0\0\0" + b",\0\0\0\0\1\0\1\0\0\2\2D\1\0" + b";" + tail)


def webp(*extra, flags=0, tail=b""):
    part = lambda k, d: k + struct.pack("<I", len(d)) + d + b"\0" * (len(d) % 2)
    body = b"WEBP" + part(b"VP8X", bytes([flags]) + b"\0" * 9) + part(b"VP8L", b"/\0\0\0\0") + b"".join(part(k, d) for k, d in extra)
    return b"RIFF" + struct.pack("<I", len(body)) + body + tail


XMP = b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>SECRET</x:xmpmeta>"
NOTED = [
    ("png", png(chunk(b"tEXt", b"Author\0SECRET"), chunk(b"iTXt", b"XML:com.adobe.xmp\0\0\0\0\0SECRET"), chunk(b"tIME", b"\7\xea\1\1\1\1\1"),
                chunk(b"eXIf", exif(1)[6:]), tail=b"SECRET"), png()),
    ("jpeg", jpeg(seg(0xe1, exif(1)), seg(0xe1, XMP), seg(0xed, b"Photoshop 3.0\0SECRET"), seg(0xfe, b"SECRET"), tail=b"\xff\xd8SECRET"), jpeg()),
    ("a jpeg's thumbnail", jpeg(thumb=True), jpeg()),
    ("gif", gif(b"!\xfe\6SECRET\0", b"!\xff\x0bXMP DataXMP\6SECRET\0", tail=b"SECRET"), gif()),
    ("webp", webp((b"EXIF", exif(1)), (b"XMP ", b"SECRET"), flags=0x0c, tail=b"SECRET"), webp()),
]


@pytest.mark.parametrize("what,raw,bare", NOTED, ids=[n[0] for n in NOTED])
def test_notes_are_left_out(what, raw, bare):
    assert b"SEC" in raw and ct.bare_picture(raw) == bare
    assert ct.bare_picture(bare) == bare  # nothing to take out: the same bytes, so the same trace


@pytest.mark.parametrize("raw", [png(chunk(b"eXIf", exif(6)[6:])), jpeg(seg(0xe1, exif(6))), webp((b"EXIF", exif(6)), flags=0x08)], ids=["png", "jpeg", "webp"])
def test_which_way_up_is_kept(raw):
    out = ct.bare_picture(raw)
    assert b"SECRET" not in out and struct.pack(">HHIH", 0x0112, 3, 1, 6) in out and ct.bare_picture(out) == out


def test_a_label_that_only_says_a_model_made_it_is_kept():
    ai = seg(0xeb, b"JP\0\1\0\0\0\1 c2pa.actions.v2 digitalSourceType/trainedAlgorithmicMedia")
    assert ct.bare_picture(jpeg(ai)) == jpeg(ai)
    for more in (b" stds.exif GPS", b" cawg.identity", b" c2pa.thumbnail.ingredient"):
        assert ct.bare_picture(jpeg(seg(0xeb, b"JP\0\1 trainedAlgorithmicMedia" + more))) == jpeg()
    assert ct.bare_picture(jpeg(seg(0xeb, b"JP\0\1 c2pa.claim digitalCapture"))) == jpeg()


def test_a_broken_picture():
    assert ct.bare_picture(png()[:-20]) == png()[:-20]  # nothing in it to hide
    assert ct.bare_picture(png(chunk(b"tEXt", b"Author\0SECRET"))[:-20]) is None


def test_a_big_broken_picture_is_read_once():
    many = png(*[chunk(b"caBX", b"")] * 100_000)
    for raw, bare in ((jpeg()[:-2] + b"\xff" * 40_000 + b"\0", None), (many, png()), (webp(*[(b"C2PA", b"")] * 100_000), webp())):
        t0 = time.perf_counter()
        got = ct.bare_picture(raw)
        assert time.perf_counter() - t0 < 2 and got == (bare or raw)


def test_a_session_carries_bare_pictures():
    raw = jpeg(seg(0xe1, exif(3)), seg(0xfe, b"SECRET"))
    msgs = [{"role": "user", "content": ct.IMG, "attachments": [{"type": "image/jpeg", "data": base64.b64encode(raw).decode()}]},
            {"role": "assistant", "content": "ok"}]
    got = ct.finish(json.loads(json.dumps(msgs)))
    assert b"SECRET" not in base64.b64decode(got[0]["attachments"][0]["data"]) and got[0]["content"] == "[image 1]"
    msgs[0]["attachments"][0]["data"] = base64.b64encode(png(chunk(b"tEXt", b"Author\0SECRET"))[:-20]).decode()
    got = ct.finish(msgs)
    assert "attachments" not in got[0] and got[0]["content"].startswith("[image left out: ")
