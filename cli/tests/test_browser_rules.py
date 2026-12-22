"""The upload page has the rules' checks written again in JavaScript. This runs both on
the same made-up session: what one takes out, the other has to take out too."""
import json, os, shutil, subprocess, sys
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import commontraces as ct
from test_gaps import BESIDE, CLEANED, KEEP, KNOWN, LEAKS, WORDS

SUBMIT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "server", "static", "submit.js")
RUN = r"""
const fs = require("fs"), vm = require("vm");
const [js, input] = [fs.readFileSync(process.argv[1], "utf8"), JSON.parse(fs.readFileSync(0, "utf8"))];
const end = js.indexOf("// The privacy model is the one the cli runs");
if (end < 0) throw new Error("submit.js has no Redactor where this test looks for it");
const page = { document: { getElementById: () => ({ dataset: {} }) }, atob, out: null, input };
vm.runInNewContext(js.slice(0, end) + `
rules = input.rules;
const r = new Redactor();
for (const x of input.known) { r.map.set(x.value, x.placeholder); r.seen.set(x.value, { kind: x.kind, times: 1 }); }
out = { words: r.words(input.words, input.beside),
        texts: input.texts.map((t) => { const r = new Redactor(); return r.spread(r.applyStructured(t)); }) };`, page);
process.stdout.write(JSON.stringify(page.out));
"""


@pytest.mark.skipif(not shutil.which("node") or not os.path.exists(SUBMIT), reason="needs node and the site's files")
def test_the_upload_page_takes_out_what_the_cli_does():
    row = lambda text: json.dumps({"type": "message", "message": {"role": "tool", "content": text}}, ensure_ascii=False)
    nested = lambda text: row(json.dumps({"file_path": "a.txt", "content": "first\n" + text}, ensure_ascii=False))
    texts = [f(t) + "\n" for t in [x[1] for x in LEAKS] + KEEP for f in (row, nested)]
    r = subprocess.run(["node", "-e", RUN, SUBMIT], input=json.dumps({"rules": ct.rules_json(), "texts": texts, "known": KNOWN, "words": WORDS, "beside": BESIDE}),
                       capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert r.returncode == 0, r.stderr
    opened = lambda s: [json.loads(v) if v[:1] == "{" else v for v in [json.loads(s)["message"]["content"]]]
    out = json.loads(r.stdout)
    assert out["words"] == CLEANED  # the title and notes, which the page cleans when you save
    for text, page in zip(texts, out["texts"]):
        red = ct.Redactor()
        assert opened(page) == opened(red.spread(red.apply_structured(text))), text
