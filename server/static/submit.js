// Redaction runs here, in the browser. The original file is never sent.
const $ = (id) => document.getElementById(id);
const root = $("submit");
let rules = null;

const GENERIC_USERS = new Set(["user","ubuntu","root","runner","admin","node","app","USER","shared","Shared","ec2-user","vscode","codespace","debian","you","me",
  "cloud-user","fedora","core","centos","bitnami","almalinux","suse","alpine","nobody","opc","nonroot"]);
const EXAMPLE_DOMAINS = ["example.com","example.org","example.net","anthropic.com","openai.com","users.noreply.github.com","localhost"];
const PLACEHOLDER = /^\[[A-Z_]+_\d+\]$/;

function shannon(s) {
  const c = {}; for (const ch of s) c[ch] = (c[ch] || 0) + 1;
  return -Object.values(c).reduce((a, n) => a + (n / s.length) * Math.log2(n / s.length), 0);
}
function luhn(s) {
  const d = [...s].filter((c) => c >= "0" && c <= "9").map(Number);
  if (d.length < 13 || d.length > 19) return false;
  let t = 0; d.reverse().forEach((x, i) => { if (i % 2) { x *= 2; if (x > 9) x -= 9; } t += x; });
  return t % 10 === 0 && new Set(d).size > 1;
}
function publicIp(s) {
  const p = s.split(".").map(Number);
  if (p.length !== 4 || p.some((x) => isNaN(x) || x > 255)) return false;
  const [a, b] = p;
  if ([0, 10, 127].includes(a) || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) return false;
  if (["1.1.1.1","8.8.8.8","8.8.4.4","1.0.0.1"].includes(s)) return false;
  return a >= 11 || b >= 10;
}
const CHECKS = {
  entropy: (v) => shannon(v) >= 3.2 && /\d/.test(v) && /[A-Za-z]/.test(v),
  luhn, public_ip: publicIp,
  not_example: (v) => !EXAMPLE_DOMAINS.some((d) => v.toLowerCase().split("@").pop().endsWith(d)),
  not_generic_user: (v) => !GENERIC_USERS.has(v),
};

class Redactor {
  constructor(emailCheck = null) {
    this.map = new Map(); this.counts = {}; this.found = {}; this.seen = new Map();
    this.emailCheck = emailCheck; this.emailHints = [];
  }
  ph(value, label, kind = "pii", times = 1) {
    if (!this.map.has(value)) { this.counts[label] = (this.counts[label] || 0) + 1; this.map.set(value, `[${label}_${this.counts[label]}]`); }
    this.found[label] = (this.found[label] || 0) + times;
    const s = this.seen.get(value) || { kind, times: 0 }; s.times += times; this.seen.set(value, s);
    return this.map.get(value);
  }
  // One line for each replaced value: the placeholder, then what it stood for. A key is
  // cut short: enough to tell which one it is, without the whole key on screen.
  replaced() {
    const w = Math.max(0, ...[...this.map.values()].map((p) => p.length));
    return [...this.map].map(([value, ph]) => {
      const { kind, times } = this.seen.get(value);
      let v = value.replace(/\s+/g, " ");
      if (kind === "secret") v = v.length > 16 ? v.slice(0, 6) + "…" + v.slice(-4) : v.slice(0, 3) + "…";
      else if (v.length > 70) v = v.slice(0, 67) + "…";
      return `${ph.padEnd(w)}  ${v}${times > 1 ? `  (${times} times)` : ""}`;
    });
  }
  // prefix is context the rules may read but not change: a JSON key, so that
  // {"api_key": "..."} is still seen as an assigned secret.
  applyRules(text, prefix = "") {
    const spans = [], full = prefix + text, n = prefix.length;
    for (const r of rules) {
      const rx = new RegExp(r.pattern, "gd"); const g = r.group || 0;
      for (const m of full.matchAll(rx)) {
        const v = m[g]; if (v == null || PLACEHOLDER.test(v)) continue;
        if (r.check && !CHECKS[r.check](v)) continue;
        const [s, e] = m.indices[g]; if (s >= n) spans.push([s - n, e - n, v, r]);
      }
    }
    spans.sort((x, y) => x[0] - y[0] || (y[1] - y[0]) - (x[1] - x[0]));
    let out = "", pos = 0;
    for (const [s, e, v, r] of spans) {
      if (s < pos) continue;
      const ph = this.ph(v, r.label, r.kind);
      out += text.slice(pos, s) + ph;
      pos = e;
      // JS indexes UTF-16 units. The classifier trims to 512 code points on each side.
      if (r.id === "email" && this.emailCheck && this.emailHints.length < 20 &&
          this.emailCheck(text.slice(Math.max(0, s - 1024), s), text.slice(e, e + 1024))) {
        this.emailHints.push(ph + " occurrence " + this.seen.get(v).times);
      }
    }
    return out + text.slice(pos);
  }
  // JSON and JSONL are redacted string by string, after decoding escapes: on the raw
  // text a key right after a "\n" escape is missed, and a match can cut the escape.
  applyStructured(text) {
    const walk = (o) => typeof o === "string" ? this.applyRules(o)
      : Array.isArray(o) ? o.map(walk)
      : o && typeof o === "object" ? Object.fromEntries(Object.entries(o).map(([k, v]) =>
          [walk(k), typeof v === "string" ? this.applyRules(v, k + "=") : walk(v)])) : o;
    const lines = text.split("\n").filter((l) => l.trim());
    try { return lines.map((l) => JSON.stringify(walk(JSON.parse(l)))).join("\n") + "\n"; } catch {}
    try { return JSON.stringify(walk(JSON.parse(text))); } catch {}
    return this.applyRules(text);
  }
  applyValues(text, vals) {
    vals = [...new Map(vals.map((v) => [v[0].trim(), v])).values()].sort((a, b) => b[0].length - a[0].length);
    for (const [raw, label] of vals) {
      const v = raw.trim();
      if (v.length < 3 || /\[[A-Z_]+_\d+\]/.test(v)) continue;
      // The text is JSON: a value with a new line or a quote in it is written there with its escapes.
      const quote = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), written = JSON.stringify(v).slice(1, -1);
      // whole words only, so "Ann" doesn't turn "Annotate" into "[PERSON_1]otate". In JSON a new
      // line is written \n: a word right after one starts a line, though an n comes before it.
      const rx = new RegExp("(?:(?<![A-Za-z0-9_])|(?<=\\\\[nrt]))(?:" + quote(written) + (written === v ? "" : "|" + quote(v)) + ")(?![A-Za-z0-9_])", "g");
      const n = (text.match(rx) || []).length;
      if (!n) continue;
      const ph = this.ph(v, label, "pii", n);
      text = text.replace(rx, () => ph);
    }
    return text;
  }
}

// The privacy model is the one the cli runs: the same repository at the same fixed
// version, read here by onnxruntime in the browser. Its tags become values to replace the
// way the cli does it (onnx_spans and model_findings there), so both agree on a session.
const MODEL = { repo: root.dataset.model, revision: root.dataset.modelRevision, file: root.dataset.modelFile };
const MODEL_CUTOFF = 0.5;  // a tag is replaced from here up: more likely private than not
// The model's label, and the placeholder it becomes. A company, a place, a link, a date
// and a job title stay in, as in the cli: most are public.
const MODEL_LABELS = { PERSON: "PERSON", USERNAME: "USER", EMAIL: "EMAIL", PHONE: "PHONE", ADDRESS: "ADDRESS", IP: "IP",
  SECRET: "SECRET", GOV_ID: "GOV_ID", FINANCIAL: "ACCOUNT", ID: "ID", DOB: "BIRTHDATE" };
// Agents and models that the model takes for people.
const NOT_PEOPLE = new Set(["claude","claude code","codex","gemini","copilot","cursor","cline","goose","qwen","aider",
  "chatgpt","gpt","grok","sonnet","opus","haiku","anthropic","openai"]);
const PACKED = /[A-Za-z0-9+/=_-]{512,}/g;  // a long run with no break in it: the model doesn't read these
const GLUE = new Set([" ", "-", ".", "_", "@", "/", ":", "+", ","]);
const ALNUM = /[\p{L}\p{N}]/u, SPACE = /\s/;
// The tokenizer cuts text at these, so a word between two of them is tokenized by itself.
const WORD = /[^\t\n\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/g;

// The model runs on the page's own thread. Between two windows the page gets a turn, so
// the progress line is drawn and the tab still answers. A timer would do it too, but a
// tab in the background gets one a second, so this posts itself a message instead.
const turn = new MessageChannel();
let wake = null;
turn.port1.onmessage = () => wake && wake();
const breathe = () => new Promise((done) => { wake = done; turn.port2.postMessage(0); });

let loaded = null;
function loadModel(status) {
  loaded = loaded || (async () => {
    const lib = await import("https://cdn.jsdelivr.net/npm/@huggingface/transformers@4.3.2");
    const files = {};
    const progress_callback = (p) => {
      if (p.status !== "progress" || !p.total) return;
      files[p.file] = [p.loaded, p.total];
      const got = Object.values(files).reduce((n, f) => n + f[0], 0), all = Object.values(files).reduce((n, f) => n + f[1], 0);
      if (all > 5e6) status(`downloading the privacy model: ${Math.round(got / 1e6)} of ${Math.round(all / 1e6)} MB`);
    };
    const opts = { revision: MODEL.revision, progress_callback };
    const tok = await lib.AutoTokenizer.from_pretrained(MODEL.repo, opts);
    const net = await lib.AutoModelForTokenClassification.from_pretrained(MODEL.repo,
      { ...opts, subfolder: "", model_file_name: MODEL.file, dtype: "fp32", device: "wasm" });
    const names = net.config.id2label, labels = Object.keys(names).map((i) => String(names[i]).replace(/^[BIES]-/, ""));
    const bare = tok.encode("a", { add_special_tokens: false }), edged = tok.encode("a");
    return { lib, tok, net, labels, o: Math.max(0, labels.indexOf("O")), words: new Map(),
             ends: edged.length === bare.length + 2 ? [edged[0], edged[edged.length - 1]] : null };
  })();
  loaded.catch(() => { loaded = null; });  // a download that broke off is tried again next time
  return loaded;
}

// A word's tokens, and how long each one is in the word when together they spell it
// ("▁" marks where a word starts). When they don't, every token stands for the whole word.
function wordTokens(m, word) {
  let w = m.words.get(word);
  if (!w) {
    const ids = m.tok.encode(word, { add_special_tokens: false }), toks = m.tok.tokenize(word);
    const bare = toks.map((t, i) => (i === 0 && t.startsWith("\u2581") ? t.slice(1) : t));
    // a character the tokenizer doesn't know comes back as one "unknown" token: no sizes then
    w = { ids, sizes: toks.length === ids.length && bare.join("") === word ? bare.map((t) => t.length) : null };
    if (m.words.size < 300000) m.words.set(word, w);
  }
  return w;
}

// For each token: the chance it's private, and its likeliest label. The model reads 510
// tokens at a time, each window lapping the one before, and the middle of each is kept.
async function chances(m, ids) {
  const n = ids.length, wide = 510, lap = 64, L = m.labels.length, edge = m.ends ? 1 : 0, starts = [0];
  while (starts[starts.length - 1] + wide < n) starts.push(Math.min(starts[starts.length - 1] + wide - lap, n - wide));
  const chance = new Float32Array(n), label = new Uint8Array(n);
  for (let i = 0; i < starts.length; i++) {
    const at = starts[i], k = Math.min(wide, n - at), len = k + 2 * edge;
    const x = new BigInt64Array(len), mask = new BigInt64Array(len).fill(1n);
    if (edge) { x[0] = BigInt(m.ends[0]); x[len - 1] = BigInt(m.ends[1]); }
    for (let j = 0; j < k; j++) x[j + edge] = BigInt(ids[at + j]);
    const out = await m.net({ input_ids: new m.lib.Tensor("int64", x, [1, len]), attention_mask: new m.lib.Tensor("int64", mask, [1, len]) });
    const z = out.logits.data;
    await breathe();
    const lo = i === 0 ? 0 : Math.floor((starts[i - 1] + wide - at) / 2);
    const hi = i === starts.length - 1 ? k : k - Math.floor((at + wide - starts[i + 1]) / 2);
    for (let j = lo; j < hi; j++) {
      const row = (j + edge) * L;
      let top = -Infinity, sum = 0, best = 0, bestv = -Infinity;
      for (let c = 0; c < L; c++) top = Math.max(top, z[row + c]);
      for (let c = 0; c < L; c++) {
        sum += Math.exp(z[row + c] - top);
        if (c !== m.o && z[row + c] > bestv) { bestv = z[row + c]; best = c; }
      }
      chance[at + j] = 1 - Math.exp(z[row + m.o] - top) / sum; label[at + j] = best;
    }
  }
  return [chance, label];
}

// Tags from tokens: neighbours with one label, each private with a chance of at least
// `at`, grown to whole words.
function tags(text, places, chance, label, labels, at) {
  const runs = []; let cur = null;
  for (let i = 0; i < places.length; i++) {
    let [a, b] = places[i];
    if (chance[i] < at || b <= a) continue;
    while (a < b && SPACE.test(text[a])) a++;
    const name = labels[label[i]];
    if (cur && cur.label === name && (a <= cur.end || (a - cur.end <= 1 && GLUE.has(text.slice(cur.end, a))))) {
      cur.end = Math.max(cur.end, b); cur.score = Math.max(cur.score, chance[i]);
    } else { cur = { start: a, end: b, label: name, score: chance[i] }; runs.push(cur); }
  }
  const out = [];
  for (const r of runs) {
    let a = r.start, b = r.end, k = 0;
    while (a > 0 && ALNUM.test(text[a - 1]) && ALNUM.test(text[a]) && k < 256) { a--; k++; }  // a tag never stops inside a word
    k = 0;
    while (b < text.length && ALNUM.test(text[b]) && ALNUM.test(text[b - 1]) && k < 256) { b++; k++; }
    const last = out[out.length - 1];
    if (last && a <= last.end && (last.label === r.label || a < last.end)) { last.end = Math.max(last.end, b); last.score = Math.max(last.score, r.score); }
    else if ([...text.slice(a, b)].filter((c) => ALNUM.test(c)).length >= 2) out.push({ start: a, end: b, label: r.label, score: r.score });
  }
  return out;
}

// text[a:b] without what the model left round a tag: space, the comma or full stop that
// goes on with the sentence, a quote or a bracket that nothing in it pairs with.
const CLOSES = { ")": "(", "]": "[", "}": "{", ">": "<" }, OPENS = { "(": ")", "[": "]", "{": "}", "<": ">" };
function tighten(text, a, b) {
  const count = (ch) => { let n = 0; for (let i = a; i < b; i++) if (text[i] === ch) n++; return n; };
  while (a < b) {
    const first = text[a], last = text[b - 1];
    if (SPACE.test(first) || ("\"'`".includes(first) && count(first) % 2) || (OPENS[first] && count(first) > count(OPENS[first]))) a++;
    else if (SPACE.test(last) || ".,;:!?".includes(last) || ("\"'`".includes(last) && count(last) % 2) || (CLOSES[last] && count(last) > count(CLOSES[last]))) b--;
    else break;
  }
  return [a, b];
}

// The model reads a session the way a person does: one piece of text at a time, with its
// escapes decoded, and none of the file's ids, roles and dates. Read as raw JSON it tags
// tool-call ids as secrets. `names` are words the session itself is made of, like `Bash`.
const NOT_TEXT = new Set(["type","role","id","uuid","parentUuid","sessionId","session_id","timestamp","model","version","name",
  "tool_use_id","toolUseID","call_id","toolCallId","requestId","messageId","leafUuid","signature","encrypted_content",
  "media_type","stop_reason","harness","cwd","gitBranch","userType","originator","cli_version"]);
const AN_ID = /^(?:[0-9a-f]{8}-[0-9a-f-]{20,}|[0-9a-f]{16,}|\d{4}-\d\d-\d\dT[\d:.+-]+Z?|(?:toolu|call|msg|req|resp|fc|rs|item|chatcmpl)_[\w-]+)$/i;
function textFields(text) {
  const seen = new Set();
  const names = new Set(["session","message","user","assistant","tool","system","type","role","content","reasoningContent","toolCalls",
    "toolCallId","function","name","arguments","attachments","data","file","model","harness"]);
  const walk = (o, key, depth) => {
    if (typeof o === "string") {
      if (NOT_TEXT.has(key) || AN_ID.test(o)) return;
      if (depth < 3 && /^\s*[[{]/.test(o)) { try { return walk(JSON.parse(o), key, depth + 1); } catch {} }  // a tool's arguments, kept as JSON
      if (o.trim().length >= 3) seen.add(o);
    } else if (Array.isArray(o)) o.forEach((x) => walk(x, key, depth));
    else if (o && typeof o === "object") {
      if (typeof o.name === "string" && (o.type === "tool_use" || o.type === "function_call" || "input" in o || "arguments" in o)) names.add(o.name);
      if (typeof o.model === "string") names.add(o.model);
      for (const [k, v] of Object.entries(o)) walk(v, k, depth);
    }
  };
  const lines = text.split("\n").filter((l) => l.trim());
  try { lines.forEach((l) => walk(JSON.parse(l), "", 0)); return [[...seen], names]; } catch { seen.clear(); }
  try { walk(JSON.parse(text), "", 0); return [[...seen], names]; } catch {}
  return [[text], names];
}

async function modelValues(text, status) {
  status("loading the privacy model…");
  const m = await loadModel(status), [fields, names] = textFields(text);
  const total = fields.reduce((n, s) => n + s.length, 0) || 1, vals = [];
  let done = 0;
  for (const s of fields) {
    status(`privacy model: ${Math.round((100 * done) / total)}%`);
    const ids = [], places = [];
    for (const w of s.replace(PACKED, (x) => " ".repeat(x.length)).matchAll(WORD)) {
      const t = wordTokens(m, w[0]); let at = w.index;
      t.ids.forEach((id, i) => {
        ids.push(id);
        if (t.sizes) { places.push([at, at + t.sizes[i]]); at += t.sizes[i]; } else places.push([w.index, w.index + w[0].length]);
      });
    }
    if (ids.length) {
      const [chance, label] = await chances(m, ids);
      for (const t of tags(s, places, chance, label, m.labels, MODEL_CUTOFF)) {
        const [a, b] = tighten(s, t.start, t.end), v = s.slice(a, b), ph = MODEL_LABELS[t.label];
        if (a < b && ph && !names.has(v) && !(ph === "PERSON" && NOT_PEOPLE.has(v.toLowerCase()))) vals.push([v, ph]);
      }
    }
    done += s.length;
  }
  return vals;
}

// A picture's bytes are held aside while the text is cleaned. The rules and the model read
// text: megabytes of base64 would slow them to a crawl, and a chance match would break the picture.
const isBlob = (k, v, o) => v.startsWith("data:image/") || (k === "data" && /^image\//.test(
  String((String(o.type || "").includes("/") ? o.type : o.media_type || o.mimeType || o.mime_type || o.mime) || "")));
function holdPictures(text) {
  let held = [];
  const walk = (o) => Array.isArray(o) ? o.map(walk)
    : o && typeof o === "object" ? Object.fromEntries(Object.entries(o).map(([k, v]) =>
        [k, typeof v === "string" && v.length > 100 && isBlob(k, v, o) ? `<picture ${held.push(v)}, kept as it is>` : walk(v)])) : o;
  const lines = text.split("\n").filter((l) => l.trim());
  try { return [lines.map((l) => JSON.stringify(walk(JSON.parse(l)))).join("\n") + "\n", held]; } catch { held = []; }
  try { return [JSON.stringify(walk(JSON.parse(text))), held]; } catch {}
  return [text, []];
}
const putPictures = (text, held) => text.replace(/<picture (\d+), kept as it is>/g, (m, n) => held[n - 1] ?? m);

let fileText = "", pictures = [];
const status = (s) => ($("status").textContent = s);
$("file").addEventListener("change", async (e) => {
  const f = e.target.files[0]; if (!f) return;
  if (f.size > 25 * 1024 * 1024) { $("status").textContent = "That file is over 25 MB."; return; }
  fileText = await f.text(); $("status").textContent = `${f.name}, ${Math.round(f.size / 1024)} KB`;
});

$("redact").addEventListener("click", async () => {
  const text = fileText || $("paste").value;
  if (!text.trim()) return status("Pick a file or paste something first.");
  $("redact").disabled = true;
  try {
    rules = rules || await (await fetch("/rules.json")).json();
    const option = $("email-hints");
    let emailCheck = null;
    if (option?.checked) {
      try {
        const { emailReviewer } = await import(option.dataset.src);
        emailCheck = emailReviewer(JSON.parse(option.dataset.model));
      } catch {
        // A missing optional module must not stop redaction.
      }
    }
    const r = new Redactor(emailCheck);
    const [body, held] = holdPictures(text);
    pictures = held;
    let out = r.applyStructured(body);
    if ($("use-model")?.checked) {
      try { out = r.applyValues(out, await modelValues(out, status)); }
      catch (err) { status(`The privacy model didn't load here (${err.message}). The pattern rules still ran.`); }
    }
    const parts = Object.entries(r.found).map(([k, n]) => `${k.toLowerCase()} ${n}`);
    $("summary").textContent = (parts.length ? `Replaced: ${parts.join(", ")}.` : "No matches. Read it anyway: names and private details can still be in there.")
      + (held.length ? ` It has ${held.length} picture${held.length === 1 ? "" : "s"}, and nothing reads a picture for you: look at ${held.length === 1 ? "it" : "each one"} on the draft's page before you publish.` : "");
    if (option?.checked && !emailCheck) $("summary").textContent += " Email hints were unavailable.";
    if (r.emailHints.length) {
      $("summary").textContent += " Possible code among email matches (up to 20 shown): " +
        r.emailHints.join(", ") + ". All remain masked.";
    }
    const lines = r.replaced();
    $("replaced").hidden = !lines.length; $("replaced").open = false; $("replaced-list").textContent = lines.join("\n");
    $("out").value = out; $("review").hidden = false;
    if (!$("status").textContent.startsWith("The privacy")) status("");
    if (!$("title").value) {
      const m = out.match(/"content"\s*:\s*"([^"]{8,100})/); if (m) $("title").value = m[1].replace(/\\n/g, " ").slice(0, 100);
    }
  } finally { $("redact").disabled = false; }
});

$("save").addEventListener("click", async () => {
  $("err").textContent = ""; $("save").disabled = true;
  try {
    const headers = { "Content-Type": "application/json", "X-CSRF": root.dataset.csrf };
    const meta = { title: $("title").value, notes: $("notes").value, outcome: $("outcome").value, kind: $("kind").value, show_secrets: true };
    const content = putPictures($("out").value, pictures);
    const file = new Blob([content], { type: "application/x-ndjson" });
    // With a bucket, the file goes straight to it and only the metadata comes here.
    const up = await fetch("/api/upload", { method: "POST", headers, body: JSON.stringify({ bytes: file.size }) });
    if (up.ok) {
      const u = await up.json();
      status("Uploading…");
      const put = await fetch(u.url, { method: "PUT", headers: u.headers, body: file });
      if (!put.ok) throw new Error("the upload to storage failed (" + put.status + "), try again");
      meta.key = u.key;
    } else if (up.status === 404) {
      meta.content = content;
    } else {
      throw new Error((await up.json()).error || up.statusText);
    }
    const res = await fetch("/api/draft", { method: "POST", headers, body: JSON.stringify(meta) });
    const d = await res.json();
    if (res.status === 422 && d.secrets && d.secrets.length) {
      // gitleaks on the site found more than the rules here did. Take those values out of
      // the text on this page, and let the person look before they save again.
      let out = $("out").value, n = 0;
      let next = Math.max(0, ...[...out.matchAll(/\[SECRET_(\d+)\]/g)].map(m => +m[1])) + 1;
      // A value too short to look for everywhere is left for the person to take out by hand.
      const values = [...new Set(d.secrets.filter(x => x.replace !== false).map(x => x.value).filter(Boolean))].sort((a, b) => b.length - a.length);
      for (const v of values) {
        const once = JSON.stringify(v).slice(1, -1);  // as it stands inside a JSON string, and inside JSON kept in one
        const forms = new Set([v, once, JSON.stringify(once).slice(1, -1)]);
        let hit = false;
        for (const f of forms) if (out.includes(f)) { out = out.split(f).join(`[SECRET_${next}]`); hit = true; }
        if (hit) { n++; next++; }
      }
      if (n) {
        $("out").value = out;
        throw new Error(`gitleaks found ${n} more value${n === 1 ? "" : "s"} that look${n === 1 ? "s" : ""} like a secret. ${n === 1 ? "It's" : "They're"} replaced in the text above now. Check it and save again.`);
      }
    }
    if (!res.ok) throw new Error(d.error || res.statusText);
    location.href = d.review_url;
  } catch (err) { $("err").textContent = err.message; } finally { $("save").disabled = false; }
});
