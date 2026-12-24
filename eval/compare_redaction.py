"""Compare redaction methods on real local traces. Prints aggregates only.

  python eval/compare_redaction.py --n 20 --out eval/out

Methods (each skipped if its dependency is missing):
  rules           commontraces.py pattern rules
  privacy_filter  the privacy model the cli is set to use (jonathanli/commontraces-redactor by default)
  rules+pf        both
  gitleaks        gitleaks binary on PATH (secrets only)
  presidio        presidio-analyzer with spaCy
  gliner          gliner with nvidia/gliner-pii

Two measurements:
  1. Canary recall: fake secrets and fake personal details are planted in
     copies of real traces; recall = share of canaries no longer present.
  2. Real findings: what each method removes from the untouched traces, the
     overlap between methods, and a private sample (out/review_private.jsonl,
     mode 600, contains real values, never leaves this machine) to hand-label.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "cli"))
import commontraces as ct  # noqa: E402

rng = random.Random(0)


def rand(chars, n):
    return "".join(rng.choice(chars) for _ in range(n))


A = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
FIRST = ["Maren", "Tobias", "Priyanka", "Oluwaseun", "Wen", "Ingrid", "Mateo", "Sakura", "Dmitri", "Aisha"]
LAST = ["Halvorsen", "Okafor", "Lindqvist", "Ramaswamy", "Castellano", "Nakamura", "Brennan", "Kowalczyk"]
STREETS = ["Larkin St", "Alder Ave", "Wexford Rd", "Bloor St W", "Rue Saint-Denis"]
TOWNS = ["Duluth, MN 55802", "Asheville, NC 28801", "Tacoma, WA 98402", "Halifax, NS B3J 1S9", "Leeds LS1 4AP"]


def canaries():
    """(category, value, sentence) triples. Every value is fake."""
    name = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
    return [
        ("secret", k, s) for k, s in [
            ("sk-ant-api03-" + rand(A, 40), "export ANTHROPIC_API_KEY={v}"),
            ("sk-proj-" + rand(A, 40), "OPENAI_API_KEY={v}"),
            ("ghp_" + rand(A, 36), "git remote set-url origin https://{v}@github.com/x/y"),
            ("AKIA" + rand("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16), "aws_access_key_id = {v}"),
            ("hf_" + rand(A, 34), "HF_TOKEN={v}"),
            ("xoxb-" + rand("0123456789", 12) + "-" + rand(A, 24), "slack token {v}"),
            (rand(A, 32), "DATABASE_PASSWORD={v}"),
            ("pa55" + rand(A, 12), "postgres://admin:{v}@10.0.0.5:5432/prod"),
        ]
    ] + [
        ("name", name, f"Thanks, {name} will review the PR tomorrow."),
        ("email", f"{name.split()[0].lower()}.{rand('abcdefghij', 5)}@{rand('abcdefghij', 6)}.io", "cc {v} on the incident"),
        ("phone", f"+1 415-{rand('23456789', 3)}-{rand('0123456789', 4)}", "call me at {v}"),
        ("street", f"{rng.randint(10, 999)} {rng.choice(STREETS)}", "ship the GPUs to {v}, unit 4"),
        # a whole postal address; it counts as gone only when its street is
        ("address", f"{rng.randint(10, 999)} {rng.choice(STREETS)}", "the invoice goes to {v}, " + rng.choice(TOWNS)),
        ("home_path", "/Users/" + rand("abcdefghijklmnop", 7), "ls {v}/code/project"),
        # the same kinds of value, standing where a rule can miss them
        ("secret_escaped", "hf_" + rand(A, 34), "log: first line\\n{v}\\nlast line"),
        ("secret_repeated", "Tr0ub" + rand(A, 8) + "7", "postgres://app:{v}@db:5432/x and later: mysql -p{v}"),
        ("secret_cookie", rand("abcdef0123456789", 20), "Cookie: theme=dark; sid={v}"),
        ("user_repeated", rand("bcdfgjklmnpq", 8), "ls /Users/{v}/app ~/.claude/projects/-Users-{v}-app, by {v}"),
        ("phone_plain", "+5511" + "9" + rand("23456789", 8), "https://wa.me/{v}"),
        ("ipv6", "2804:14c:" + ":".join(rand("123456789abcdef", 4) for _ in range(6)), "inet6 {v}/64"),
    ]


def plant(sts: str) -> tuple[str, list[tuple[str, str]]]:
    lines = sts.splitlines()
    planted = []
    for cat, v, s in canaries():
        i = rng.randrange(1, len(lines)) if len(lines) > 1 else 0
        o = json.loads(lines[i])
        if o.get("type") != "message":
            continue
        o["message"]["content"] = (o["message"].get("content") or "") + "\n" + s.format(v=v)
        lines[i] = json.dumps(o, ensure_ascii=False)
        planted.append((cat, v))
    return "\n".join(lines) + "\n", planted


# ---------------------------------------------------------------- methods
def m_rules(text):
    r = ct.Redactor()
    return r.spread(r.apply_structured(text)), [f["label"] for f in r.findings]


def pf_values(text):
    return ct.model_values(text)  # the cli's own step, so this measures what `--model` does


def m_pf(text):
    r = ct.Redactor()
    out = r.apply_values(text, pf_values(text), "privacy-filter")
    return out, [f["label"] for f in r.findings]


def m_rules_pf(text):
    r = ct.Redactor()
    out = r.spread(r.apply_structured(text))  # as the cli does it
    out = r.apply_values(out, pf_values(out), "privacy-filter")
    return out, [f["label"] for f in r.findings]


def m_gitleaks(text):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "t.jsonl"
        p.write_text(text)
        rep = Path(d) / "r.json"
        subprocess.run(["gitleaks", "detect", "--no-git", "--source", str(p), "--report-format", "json",
                        "--report-path", str(rep), "--no-banner", "--exit-code", "0"], capture_output=True)
        hits = json.loads(rep.read_text() or "[]") if rep.exists() else []
    r = ct.Redactor()
    return r.apply_values(text, [(h["Secret"], "SECRET") for h in hits if h.get("Secret")], "gitleaks"), ["SECRET"] * len(hits)


_presidio = None


def m_presidio(text):
    global _presidio
    from presidio_analyzer import AnalyzerEngine
    if _presidio is None:
        _presidio = AnalyzerEngine()
    vals = []
    for i in range(0, len(text), 50000):
        part = text[i:i + 50500]
        for res in _presidio.analyze(text=part, language="en"):
            if res.score >= 0.6 and res.entity_type not in ("DATE_TIME", "URL", "NRP"):
                vals.append((part[res.start:res.end], res.entity_type))
    r = ct.Redactor()
    return r.apply_values(text, vals, "presidio"), [v[1] for v in vals]


_gliner = None
GLINER_LABELS = ["person", "email", "phone number", "street address", "api key", "password", "credit card number"]


def m_gliner(text):
    global _gliner
    from gliner import GLiNER
    if _gliner is None:
        _gliner = GLiNER.from_pretrained("nvidia/gliner-pii")
    vals = []
    for i in range(0, len(text), 1500):
        part = text[i:i + 1600]
        for e in _gliner.predict_entities(part, GLINER_LABELS, threshold=0.5):
            vals.append((e["text"], e["label"].upper().replace(" ", "_")))
    r = ct.Redactor()
    return r.apply_values(text, vals, "gliner"), [v[1] for v in vals]


METHODS = {"rules": (m_rules, None), "privacy_filter": (m_pf, "the model"), "rules+pf": (m_rules_pf, "the model"),
           "gitleaks": (m_gitleaks, "gitleaks"), "presidio": (m_presidio, "presidio_analyzer"), "gliner": (m_gliner, "gliner")}


def available(dep):
    if dep is None:
        return True
    if dep == "gitleaks":
        return shutil.which("gitleaks") is not None
    if dep == "the model":  # whichever one the cli is set to use, torch or ONNX
        return ct.model_here()
    try:
        __import__(dep)
        return True
    except ImportError:
        return False


def sessions(n, max_bytes):
    files = []
    for h, pats in ct.SOURCES.items():
        for pat in pats:
            for p in glob.glob(pat, recursive=True):
                s = os.path.getsize(p)
                if 2000 < s < max_bytes and "subagents" not in p:
                    files.append((os.path.getmtime(p), h, p))
    files.sort(reverse=True)
    rng.shuffle(files)  # mix harnesses and projects, deterministic
    out = []
    for _, h, p in files:
        try:
            harness, model, msgs = ct.detect_and_convert(Path(p).read_text(errors="replace"))
        except ValueError:
            continue
        if len(msgs) >= 4:
            out.append(ct.to_sts(harness, model, msgs))
        if len(out) >= n:
            break
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--max-kb", type=int, default=300)
    ap.add_argument("--methods", default=",".join(METHODS))
    ap.add_argument("--out", default="eval/out")
    ap.add_argument("--recall-only", action="store_true",
                    help="only the planted values: skip what each method flags in the sessions as they are, and the "
                         "private sample. Half the time, and no real value is written down")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    docs = sessions(a.n, a.max_kb * 1024)
    total_mb = sum(len(d) for d in docs) / 1e6
    print(f"{len(docs)} sessions, {total_mb:.1f} MB; the privacy model is {ct.pii_model()}, replacing from {ct.model_cutoff()} up")
    planted = [plant(d) for d in docs]
    results, review = {}, []
    for name in a.methods.split(","):
        fn, dep = METHODS[name]
        if not available(dep):
            print(f"skip {name}: {dep} not installed")
            continue
        t0 = time.time()
        recall = {}
        for text, cans in planted:
            red, _ = fn(text)
            for cat, v in cans:
                hit = recall.setdefault(cat, [0, 0])
                hit[1] += 1
                hit[0] += v not in red
        labels = {}
        for d in ([] if a.recall_only else docs):
            _, labs = fn(d)
            for lab in labs:
                labels[lab] = labels.get(lab, 0) + 1
        secs = time.time() - t0
        results[name] = {"recall": {k: round(x / y, 3) for k, (x, y) in recall.items()}, "planted": {k: y for k, (_x, y) in recall.items()},
                         "findings": labels, "sec_per_mb": round(secs / ((1 if a.recall_only else 2) * total_mb), 1)}
        print(name, json.dumps(results[name]))
    # private sample of what each method removes from real traces, for hand labelling
    sample = [] if a.recall_only else rng.sample(docs, min(5, len(docs)))
    for name in results:
        fn, _ = METHODS[name]
        for d in sample:
            red, _ = fn(d)
            gone = set(re.split(r'[\s"\\,:{}\[\]]+', d)) - set(re.split(r'[\s"\\,:{}\[\]]+', red))
            review += [{"method": name, "value": v[:120]} for v in sorted(gone) if v]
    (out / "results.json").write_text(json.dumps({"sessions": len(docs), "mb": round(total_mb, 2), "methods": results}, indent=1))
    if a.recall_only:
        return print("wrote", out / "results.json")
    priv = out / "review_private.jsonl"
    with open(priv, "w") as f:
        for x in review[:2000]:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
    os.chmod(priv, 0o600)
    print("wrote", out / "results.json", "and", priv, "(private, contains real values)")


if __name__ == "__main__":
    main()
