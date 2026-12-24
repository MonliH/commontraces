#!/usr/bin/env python3
"""commontraces: find your agent traces, scrub them on your own machine, and share them.

  commontraces login          log in (approve a code in any browser; works over ssh)
  commontraces                select sessions, review them cleaned, and publish them
  commontraces list           sessions on this machine, newest first
  commontraces upload 3       clean session 3 here, upload it as a private draft, and publish it if you say so
  commontraces upload --since 7d --folder .   several at once: by date, folder or agent
  commontraces check 3        each value that cleaning replaces in session 3
  commontraces publish <id>   make a draft public (--anonymous: with no account on it)
  commontraces exclude ~/work never show or share sessions from a folder
  commontraces remind on      one line when you start an agent, if there are finished sessions to share
  commontraces auto on        upload finished sessions as private drafts, by itself
  commontraces delete <id>    delete one of your traces from the site
  commontraces update off     stop the cli from updating itself once a day

Nothing leaves your machine until `upload`, or by itself once you've turned
`auto` on. Nothing is public until you say so: at the keyboard, to your agent,
or on the site. Stdlib only. A privacy model also reads each
session, on this machine, once `commontraces model install` has added it.
"""
from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import json
import math
import os
import pathlib
import re
import secrets as _secrets
import sqlite3
import struct
import sys
import textwrap
import time
import urllib.error
import urllib.request
import zlib

__version__ = "0.4.9"

# ---------------------------------------------------------------------------
# Redaction rules. The server serves these as /rules.json and the browser
# compiles the same patterns, so keep them JS-compatible: no inline flags,
# no possessive quantifiers, no (?P<name>) groups.
# kind "secret" is enforced on the server (uploads that still match are
# refused); kind "pii" is redacted on the device and shown for review.
# ---------------------------------------------------------------------------

# Numbers written with a country code: how many digits follow each code. A + in front of a count, a
# date or a timestamp, as in a diff, has the wrong number of them.
_COUNTRY_DIGITS = (
    ("7|27|31|32|33|34|36|40|41|48|51|56|61|66|94|853|852|971|372|370|371|374|375|593|595|598", "8,9"), ("45|47|65", "8"),
    ("20|30|52|54|57|58|63|81|82|84|90|91|92|95|98|212|213|216|254|255|256|351|353|380|420|421|886|966|972|977", "9,10"),
    ("39|43|44|46|49|55|60|62|64|234|358|880", "8,11"), ("86", "11"))
_BR_AREA = "(?:1[1-9]|2[12478]|3[1-578]|4[1-9]|5[1345]|6[1-9]|7[134579]|8[1-9]|9[1-9])"


def _intl_phones() -> str:
    some = "|".join(r"(?:%s)(?:[ .\-()]{0,2}\d){%s}" % x for x in _COUNTRY_DIGITS)
    return r"(?:(?<![\w.+/\-])|(?<=wa\.me/))\+(?:1[ .\-(]{0,2}[2-9](?:[ .\-()]{0,2}\d){9}|" + some + r")(?![\w\-/]|[ .]?\d)"


RULES = [
    {"id": "private_key", "kind": "secret", "label": "PRIVATE_KEY",
     # Whole, or cut off before its END line, as `head` and a tool's output limit leave it (line
     # numbers are skipped). The search for END stops at the next BEGIN: without that, a text of
     # BEGIN lines and no END was read to its end once per line, and one upload could hold the site
     # up for hours.
     "pattern": r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:(?:(?!-----BEGIN)[\s\S])*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----"
                r"|(?:[^A-Za-z0-9+/=\-]{1,12}(?:\d{1,6}[^A-Za-z0-9+/=]{1,3})?[A-Za-z0-9+/=]{16,}){1,400})"},
    {"id": "aws_access_key", "kind": "secret", "label": "AWS_KEY",
     "pattern": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"},
    {"id": "anthropic_key", "kind": "secret", "label": "API_KEY",
     "pattern": r"\bsk-ant-[A-Za-z0-9_\-]{20,}"},
    {"id": "openai_key", "kind": "secret", "label": "API_KEY",
     "pattern": r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}"},
    {"id": "github_token", "kind": "secret", "label": "GITHUB_TOKEN",
     "pattern": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})"},
    {"id": "gitlab_token", "kind": "secret", "label": "API_KEY",
     "pattern": r"\bglpat-[A-Za-z0-9_\-]{20,}"},
    {"id": "slack_token", "kind": "secret", "label": "SLACK_TOKEN",
     "pattern": r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"},
    {"id": "slack_webhook", "kind": "secret", "label": "WEBHOOK",
     "pattern": r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"},
    {"id": "discord_webhook", "kind": "secret", "label": "WEBHOOK",
     "pattern": r"https://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d{15,25}/[A-Za-z0-9_\-]{30,}"},
    {"id": "google_api_key", "kind": "secret", "label": "API_KEY",
     "pattern": r"\bAIza[0-9A-Za-z_\-]{35}"},
    {"id": "google_oauth_secret", "kind": "secret", "label": "API_KEY",
     "pattern": r"\bGOCSPX-[A-Za-z0-9_\-]{20,}\b"},
    {"id": "stripe_key", "kind": "secret", "label": "API_KEY",
     "pattern": r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}"},
    {"id": "hf_token", "kind": "secret", "label": "HF_TOKEN",
     "pattern": r"\bhf_[A-Za-z0-9]{30,}"},
    {"id": "npm_token", "kind": "secret", "label": "API_KEY",
     "pattern": r"\bnpm_[A-Za-z0-9]{36}"},
    {"id": "telegram_token", "kind": "secret", "label": "API_KEY",
     "pattern": r"\b\d{7,12}:[A-Za-z0-9_\-]{30,}\b"},
    {"id": "jwt", "kind": "secret", "label": "JWT",
     # It starts where a run of its own characters starts. With \b it could start after any dash
     # inside one, and a long run of eyJ...-eyJ...- was read to its end from each of them.
     "pattern": r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"},
    {"id": "bearer", "kind": "secret", "label": "TOKEN", "group": 1, "check": "entropy",
     "pattern": r"[Bb]earer\s+([A-Za-z0-9._~+/=\-]{20,})"},
    {"id": "auth_token", "kind": "secret", "label": "TOKEN", "group": 1, "check": "entropy",
     "pattern": r"\b(?:[Pp]roxy-)?[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]\s*:\s*(?:[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][_\-]?[Kk][Ee][Yy])\s+([A-Za-z0-9._~+/=\-]{16,})"},
    {"id": "basic_auth", "kind": "secret", "label": "TOKEN", "group": 1, "check": "basic_auth",
     "pattern": r"\b[Bb]asic\s+([A-Za-z0-9+/]{8,}={0,2})"},
    # The user may be missing (redis://:pass@host), and the password may hold an @ or a /: it ends at the
    # first @ with a host right after it. A port and a path (http://host:80/x@y) are not a password.
    {"id": "url_password", "kind": "secret", "label": "PASSWORD", "group": 1,
     "pattern": r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@\"'\\]{0,64}:(?!\d{1,5}[/?#])([^\s\"'`\\<>]{3,128}?)@(?=[\w.\-\[\]:]+(?:[/?#\s\"'`\\,;)}>]|$))"},
    {"id": "assigned_secret", "kind": "secret", "label": "SECRET", "group": 1, "check": "entropy",
     "pattern": r"(?:[Aa][Pp][Ii][_\-]?[Kk][Ee][Yy]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][_\-]?[Kk][Ee][Yy]|[Ss][Ii][Gg][Nn][Ii][Nn][Gg][_\-]?[Kk][Ee][Yy]|[Aa][Cc][Cc][Ee][Ss][Ss][_\-]?[Kk][Ee][Yy]|[Aa][Cc][Cc][Oo][Uu][Nn][Tt][_\-]?[Kk][Ee][Yy]|[Aa][Uu][Tt][Hh])[A-Za-z_]{0,20}\\?[\"']?\s{0,3}[:=]\s{0,3}\\?[\"']?([A-Za-z0-9_\-./+=]{16,})"},
    {"id": "cookie", "kind": "secret", "label": "COOKIE", "group": 1, "check": "entropy",
     "pattern": r"[Ss]et-[Cc]ookie:\s{0,3}[^=\s;]{1,64}=([^\s;\"'\\]{12,})"},
    {"id": "cookie_header", "kind": "secret", "label": "COOKIE", "group": 1, "check": "entropy",
     "pattern": r"(?:(?<![\w\-])[Cc](?:ookie|OOKIE)\\?[\"']?\s{0,3}[:=]|--cookie[ =])\s{0,3}\\?[\"']?([A-Za-z0-9_.\-]{1,64}=[^\r\n\"'\\]{8,4000})"},
    # shorter than assigned_secret takes, since what stands before it says password and nothing else
    {"id": "password", "kind": "secret", "label": "PASSWORD", "group": 1, "check": "password",
     "pattern": r"(?:PASSWORD|PASSWD|PASSPHRASE|PWD|SENHA|[Pp]assword|[Pp]asswd|[Pp]assphrase|[Ss]enha|[Cc]ontrase\u00f1a|[Pp]asswort|(?<![A-Za-z])[Pp][Aa][Ss][Ss])\\?[\"']?[ \t]{0,3}[:=][ \t]{0,3}\\?[\"'`]?([^\s\"'`\\,;<>(){}\[\]|&]{6,64})(?![\w(\[{])"},
    {"id": "url_signature", "kind": "secret", "label": "TOKEN", "group": 1, "check": "entropy",
     "pattern": r"[?&](?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|X-Goog-Signature|X-Goog-Credential|[Ss]ignature|sig|token|access_token|api_key|apikey|password|passwd|pwd|secret|client_secret|refresh_token|id_token|sessionid|session_id|auth)=([^&\s\"'\\#]{12,})"},
    {"id": "meta_token", "kind": "secret", "label": "TOKEN", "group": 1, "check": "entropy",
     "pattern": r"<meta[^>]{0,80}name=\\?[\"']?[A-Za-z_\-]{0,30}(?:token|csrf)[A-Za-z_\-]{0,30}\\?[\"']?[^>]{0,40}content=\\?[\"']([^\"'\\]{12,})"},
    # personal information
    {"id": "email", "kind": "pii", "label": "EMAIL", "check": "not_example",
     "pattern": r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}\b"},
    {"id": "email_encoded", "kind": "pii", "label": "EMAIL",
     "pattern": r"\b[A-Za-z0-9._%+\-]{1,64}%40[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}\b"},
    {"id": "phone", "kind": "pii", "label": "PHONE",
     "pattern": r"(?<![\w.\-/])(?:\+\d{1,3}[ .\-]?)?\(?\d{3}\)?[ .\-]?\d{3}[ .\-]\d{4}(?![\w\-/]|\.\d)"},
    {"id": "phone_intl", "kind": "pii", "label": "PHONE", "pattern": _intl_phones()},
    {"id": "phone_br", "kind": "pii", "label": "PHONE",
     "pattern": r"(?<![\w.\-+])(?:\(?" + _BR_AREA + r"\)?[ .\-]?9\d{4}[ .\-]\d{4}|\(" + _BR_AREA + r"\)[ ]?[2-5]\d{3}[ .\-]\d{4}|55" + _BR_AREA + r"9\d{8})(?![\w\-/]|\.\d)"},
    {"id": "ssn", "kind": "pii", "label": "ID_NUMBER",
     "pattern": r"(?<![\w\-])\d{3}-\d{2}-\d{4}(?![\w\-])"},
    {"id": "br_id", "kind": "pii", "label": "ID_NUMBER", "check": "br_id",
     "pattern": r"(?<![\w.\-])(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2})(?![\w\-])"},
    {"id": "cpf_digits", "kind": "pii", "label": "ID_NUMBER", "group": 1, "check": "br_id",
     "pattern": r"[Cc][Pp][Ff][^\w\n]{0,6}(\d{11})(?!\w)"},
    {"id": "iban", "kind": "pii", "label": "ACCOUNT", "check": "iban",
     "pattern": r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"},
    {"id": "card", "kind": "pii", "label": "CARD", "check": "luhn",
     "pattern": r"(?<![\w\-.])(?:\d[ \-]?){12,18}\d(?![\w\-]|\.\d)"},
    {"id": "ipv4", "kind": "pii", "label": "IP", "check": "public_ip",
     "pattern": r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)"},
    {"id": "ipv4_host", "kind": "pii", "label": "IP", "group": 1, "check": "host_ip",  # here it can't be a version number
     "pattern": r"(?:://|@)((?:\d{1,3}\.){3}\d{1,3})(?!\w|\.\d)"},
    {"id": "ip_in_name", "kind": "pii", "label": "IP", "group": 1, "check": "host_ip",  # ec2-54-1-2-3.compute...
     "pattern": r"\b(?:ec2|ip|static|dynamic|host|pool|dsl)-(\d{1,3}(?:-\d{1,3}){3})(?=[.\-])"},
    {"id": "ipv6", "kind": "pii", "label": "IP", "check": "public_ip6",
     "pattern": r"(?<![\w:.])[23][0-9A-Fa-f]{3}:[0-9A-Fa-f:]{2,35}(?![\w:])"},
    {"id": "mac", "kind": "pii", "label": "MAC", "check": "device_mac",
     "pattern": r"(?<![\w:\-])(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}(?![\w:\-])"},
    {"id": "home_user", "kind": "pii", "label": "USER", "group": 1, "check": "not_generic_user",
     "pattern": r"(?:/Users/|/home/|/run/media/|%2F(?:Users|home)%2F|[A-Za-z]:\\{1,4}Users\\{1,4})([A-Za-z0-9._\-]{2,64})"},
    # Claude Code names a project's folder after its path: ~/.claude/projects/-home-jane-code
    {"id": "home_user_dashed", "kind": "pii", "label": "USER", "group": 1, "check": "not_generic_user",
     "pattern": r"(?:^|[\n/\\\"'=])(?:[A-Za-z]-)?-(?:Users|home)-([A-Za-z0-9._]{2,64})(?![A-Za-z0-9._])"},
]

GENERIC_USERS = {"user", "ubuntu", "root", "runner", "admin", "node", "app", "USER",
                 "shared", "Shared", "ec2-user", "vscode", "codespace", "debian", "you", "me",
                 "cloud-user", "fedora", "core", "centos", "bitnami",
                 "almalinux", "suse", "alpine", "nobody", "opc", "nonroot"}
# Accounts that run software. In a path they're replaced like any other. Elsewhere the word is just a word.
SERVICE_USERS = {"admin", "agent", "agente", "airflow", "ansible", "apache", "backup", "build", "builder", "circleci", "claude", "cloud",
                 "codex", "coder", "dashboard", "data", "default", "demo", "deploy", "deployer", "developer", "docker", "elastic", "github",
                 "gitlab", "grafana", "guest", "hadoop", "jenkins", "kafka", "linuxbrew", "local", "mysql", "nginx", "nobody", "oracle",
                 "postgres", "project", "projects", "public", "python", "redis", "sandbox", "server", "service", "spark", "staff", "student",
                 "system", "temp", "tester", "travis", "username", "usuario", "vagrant", "webapp", "worker", "workspace", "www-data"}
EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net", "localhost")
# The addresses these two put in commits and docs are public. A person's address there is a person's.
VENDOR_DOMAINS = ("anthropic.com", "openai.com")
VENDOR_NAMES = {"noreply", "no-reply", "support", "help", "privacy", "security", "legal", "press", "sales", "info", "team", "usersafety",
                "disclosure", "abuse"}


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def luhn(s: str) -> bool:
    d = [int(c) for c in s if c.isdigit()]
    if not 13 <= len(d) <= 19:
        return False
    tot = 0
    for i, x in enumerate(reversed(d)):
        if i % 2:
            x *= 2
            if x > 9:
                x -= 9
        tot += x
    return tot % 10 == 0 and len(set(d)) > 1


def public_ip(s: str, version: bool = True) -> bool:
    """version: whether it stands where a version number could."""
    try:
        p = [int(x) for x in s.split(".")]
    except ValueError:
        return False
    if len(p) != 4 or any(x > 255 for x in p):
        return False
    a, b = p[0], p[1]
    if a in (0, 10, 127) or a >= 224 or (a == 169 and b == 254) or (a == 172 and 16 <= b <= 31) \
            or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127):
        return False
    if s in ("1.1.1.1", "8.8.8.8", "8.8.4.4", "1.0.0.1"):
        return False
    # version strings like 1.2.3.4 look like IPs; require a real-looking octet
    return not version or a >= 11 or b >= 10 or max(p) > 99


def public_ip6(s: str) -> bool:
    """An IPv6 address someone could be reached at: 2000::/3, without the ones kept for
    documentation and the well-known resolvers."""
    s = s.lower()
    if s.count("::") > 1 or ":::" in s or (s.endswith(":") and not s.endswith("::")):
        return False
    groups = [g for g in s.split(":") if g]
    if any(len(g) > 4 for g in groups) or (len(groups) != 8 if "::" not in s else len(groups) > 7):
        return False
    return not s.startswith(("2001:db8:", "2001:4860:4860:", "2606:4700:4700:", "2620:fe:", "2620:119:"))


def device_mac(s: str) -> bool:
    """The address of a real network card or access point. A router's says where it stands.
    Ones that software made up, and the ones examples use, don't count."""
    o = re.split(r"[:\-]", s.lower())
    return not int(o[0], 16) & 3 and len(set(o)) > 3 and any(c.isalpha() for c in s) and ":".join(o[:3]) not in (
        "00:00:00", "00:00:5e", "00:11:22", "08:00:27", "00:0c:29", "00:50:56", "00:16:3e")


def br_id(s: str) -> bool:
    """A CPF or a CNPJ, Brazil's numbers for a person and a company, by their check digits."""
    d = [int(c) for c in s if c.isdigit()]
    if len(d) not in (11, 14) or len(set(d)) == 1:
        return False
    top = 11 if len(d) == 11 else 9  # weights go 2, 3, 4... from the right, and a CNPJ's start over after 9
    for n in (len(d) - 2, len(d) - 1):
        tot = sum(x * (2 + i % (top - 1)) for i, x in enumerate(reversed(d[:n])))
        if d[n] != (0 if tot % 11 < 2 else 11 - tot % 11):
            return False
    return True


def iban(s: str) -> bool:
    s = s.replace(" ", "")
    return 15 <= len(s) <= 34 and int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def basic_auth(s: str) -> bool:
    """Base64 that holds name:password. "basic understanding" doesn't."""
    try:
        return re.fullmatch(r"[\x20-\x7e]*:[\x20-\x7e]+", base64.b64decode(s, validate=True).decode("latin-1")) is not None
    except ValueError:
        return False


def not_example(v: str) -> bool:
    name, _, domain = v.lower().rpartition("@")
    under = lambda ds: any(domain == d or domain.endswith("." + d) for d in ds)
    return not under(EXAMPLE_DOMAINS) and not (under(VENDOR_DOMAINS) and name in VENDOR_NAMES)


def password_like(v: str) -> bool:
    """Something typed as a password, and not code that names one: `password: str`,
    `pwd = os.path`, `PASSWORD=$OTHER`, `password = password2`."""
    return (any(c.isdigit() for c in v) and any(c.isalpha() for c in v) and shannon(v) >= 2.2
            and not re.match(r"[$%*~/.#:=\-]|[Pp][Aa][Ss][Ss]|[Pp][Ww][Dd]|[Ss][Ee][Nn][Hh][Aa]|https?:|[Aa]rgon2|[Ss][Hh][Aa]-?\d|[Uu][Tt][Ff]-?\d", v)
            and not re.fullmatch(r"[A-Za-z_]\w*(?:\.\w+)+", v))


CHECKS = {
    "entropy": lambda v: shannon(v) >= 3.2 and any(c.isdigit() for c in v) and any(c.isalpha() for c in v),
    "luhn": luhn,
    "public_ip": public_ip,
    "host_ip": lambda v: public_ip(v.replace("-", "."), version=False),
    "public_ip6": public_ip6,
    "device_mac": device_mac,
    "br_id": br_id,
    "iban": iban,
    "basic_auth": basic_auth,
    "password": password_like,
    "not_example": not_example,
    "not_generic_user": lambda v: v not in GENERIC_USERS,
}

PLACEHOLDER = re.compile(r"\[[A-Z_]+_\d+\]")
_compiled = [(r, re.compile(r["pattern"])) for r in RULES]


def rules_json() -> list[dict]:
    return [{k: r[k] for k in ("id", "kind", "label", "pattern", "group", "check") if k in r} for r in RULES]


_ESCAPE = re.compile(r"\\[nrt]")


def find(text: str, kinds=("secret", "pii")):
    """Yield (start, end, value, rule) for every rule match, after checks.

    Code, logs and JSON that was cut short write a new line as \\n, two characters. What
    starts right after one has a letter before it, so no rule that looks for the start of a
    word sees it there. The rules read such text with real new lines in their place, two for
    two, so every place stays where it was. Not home_user, for C:\\Users\\nina."""
    view = _ESCAPE.sub("\n\n", text) if "\\" in text else text
    for rule, rx in _compiled:
        if rule["kind"] not in kinds:
            continue
        g, chk = rule.get("group", 0), rule.get("check")
        for m in rx.finditer(text if rule["id"] == "home_user" else view):
            a, b = m.span(g)
            v = text[a:b]
            if a < 0 or PLACEHOLDER.fullmatch(v):
                continue
            if chk and not CHECKS[chk](PLACEHOLDER.sub("", v)):  # what's already replaced counts for nothing
                continue
            yield a, b, v, rule


MAX_NAMES = 100  # usernames looked for everywhere in one trace (see spread)


class Redactor:
    """Stable placeholders: the same value gets the same [LABEL_n] everywhere."""

    def __init__(self):
        self.map: dict[str, str] = {}
        self.counts: dict[str, int] = {}
        self.findings: list[dict] = []
        self.seen: dict[str, list] = {}  # value -> [kind, how many times it was replaced]

    def placeholder(self, value: str, label: str, kind: str = "pii", times: int = 1) -> str:
        if value not in self.map:
            self.counts[label] = self.counts.get(label, 0) + 1
            self.map[value] = f"[{label}_{self.counts[label]}]"
        self.seen.setdefault(value, [kind, 0])[1] += times
        return self.map[value]

    def replaced(self) -> list[dict]:
        """Each value that was replaced, with its placeholder. These are the originals:
        show them to the person at the keyboard, and never send or log them."""
        return [{"placeholder": ph, "value": v, "kind": self.seen[v][0], "times": self.seen[v][1]}
                for v, ph in self.map.items()]

    def apply_rules(self, text: str, prefix: str = "") -> str:
        """prefix is context the rules may read but not change: a JSON key,
        so that {"api_key": "..."} is still seen as an assigned secret."""
        n = len(prefix)
        spans = sorted(((a - n, b - n, v, r) for a, b, v, r in find(prefix + text) if a >= n),
                       key=lambda s: (s[0], -(s[1] - s[0])))
        out, pos = [], 0
        for start, end, value, rule in spans:
            if start < pos:  # overlaps an earlier, longer match
                continue
            out.append(text[pos:start])
            out.append(self.placeholder(value, rule["label"], rule["kind"]))
            self.findings.append({"rule": rule["id"], "kind": rule["kind"], "label": rule["label"]})
            pos = end
        out.append(text[pos:])
        return "".join(out)

    def apply_structured(self, text: str) -> str:
        """Redact JSON or JSONL string by string, after decoding escapes. On the
        raw text a key or email right after a "\\n" escape is missed or cut
        through the escape, which breaks the JSON. Other text: apply_rules."""
        rows = _json_rows(text)
        if rows is None:
            return self.apply_rules(text)
        walk = lambda o: _map_strings(o, self.apply_rules)
        if rows and rows[0] is _WHOLE:
            return json.dumps(walk(rows[1]), ensure_ascii=False)
        return "\n".join(json.dumps(walk(r), ensure_ascii=False) for r in rows) + "\n"

    @staticmethod
    def unsafe_value(value: str) -> str | None:
        """Why a string a model flagged isn't replaced, or None when it is."""
        if len(value) < 3:
            return "under 3 characters"
        if PLACEHOLDER.search(value) or re.search(r"\[[A-Z][A-Z_]*\d*$|^[A-Z_]*_\d+\]|^[A-Z][A-Z_]*_\d+$", value):
            return "already a placeholder"  # or cut through one, like "/home/[USER_", or its inside, "USER_1"
        return None

    @staticmethod
    def value_rx(value: str):
        """Finds value as a whole word, so "Ann" doesn't turn "Annotate" into
        "[PERSON_1]otate". Code writes a new line as \\n: a word right after one starts
        a line, though the character before it is a letter."""
        return re.compile(r"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))" + re.escape(value) + r"(?![A-Za-z0-9_])")

    def apply_values(self, text: str, values: list[tuple[str, str]], source: str, everywhere: bool = False) -> str:
        """Replace exact strings wherever they stand as whole words in text a person or
        an agent wrote. A trace's own structure is left alone: a model's flag must not
        rename a tool or break the id that ties a call to its result (see _map_text).
        everywhere reaches those too, for a string a person asked to have taken out.
        A value too short to be safe is skipped, and so are long packed runs, where a
        short name turns up by chance."""
        todo = sorted({(v.strip(), label) for v, label in values}, key=lambda x: (-len(x[0]), x))
        todo = [(v, label) for v, label in todo if not self.unsafe_value(v)]
        if not todo:
            return text
        rows, fields = _text_fields(text, everywhere)
        texts = [PACKED.split(s) for _row, _path, s in fields]  # text at the even places, packed data at the odd ones
        changed = False
        for value, label in todo:
            rx = self.value_rx(value)
            n = sum(len(rx.findall(p)) for parts in texts for p in parts[::2] if value in p)
            if n:
                ph = self.placeholder(value, label, times=n)
                for parts in texts:
                    parts[::2] = [rx.sub(lambda _m: ph, p) if value in p else p for p in parts[::2]]
                self.findings.append({"rule": source, "kind": "pii", "label": label})
                changed = True
        return _put_back(rows, ["".join(parts) for parts in texts], everywhere) if changed else text

    def apply_secrets(self, text: str, values: list[str], source: str) -> str:
        """Replace what a secret scanner found, wherever it stands in a trace's text: in
        the middle of a longer string too, since a key with something stuck to it is
        still the key."""
        todo = sorted({v for v in values if v}, key=lambda v: (-len(v), v))
        rows, fields = _text_fields(text)
        texts = [f[2] for f in fields]
        changed = False
        for value in todo:
            n = sum(t.count(value) for t in texts)
            if n:
                ph = self.placeholder(value, "SECRET", "secret", times=n)
                texts = [t.replace(value, ph) if value in t else t for t in texts]
                self.findings.append({"rule": source, "kind": "secret", "label": ph[1:].rpartition("_")[0]})
                changed = True
        return _put_back(rows, texts) if changed else text

    def spread(self, text: str, own=(), beside: str = "") -> str:
        """The rules know a password by the address it stands in, and a username by the path.
        Both turn up again with nothing beside them: `mysql -p...`, `ls -l`, a prompt, a
        project's folder. Take them out there too. own is what this machine knows about the
        person using it, [(value, label)] (see own_names). beside is more text to judge a name
        by, which is not changed."""
        text = self.apply_secrets(text, [v for v, (kind, _n) in self.seen.items() if kind == "secret" and len(v) >= 8
                                         and any(c.isdigit() for c in v) and any(c.isalpha() for c in v)], "repeated")
        rows, fields = _text_fields(text, True)
        texts = [PACKED.split(f[2]) for f in fields]  # a short name turns up in packed data by chance
        whole, mine, changed = "\n".join([f[2] for f in fields] + [beside]), {v for v, _label in own}, False
        names = [(v, "USER") for v, ph in self.map.items() if ph.startswith("[USER_") and v not in mine]
        # Each name is a search through the whole text. A session with more than this many holds a list
        # of accounts, not people at work; the rest are still replaced in their paths.
        names = sorted(names, key=lambda x: -self.seen[x[0]][1])[:MAX_NAMES]
        for name, label in sorted({*own, *names}, key=lambda x: (-len(x[0]), x)):
            rx = self.name_rx(name, label, whole, name in mine, self.map.get(name, name))
            n = sum(len(rx.findall(p)) for parts in texts for p in parts[::2]) if rx else 0
            if n:
                ph = self.placeholder(name, label, times=n)
                for parts in texts:
                    parts[::2] = [rx.sub(lambda _m: ph, p) for p in parts[::2]]
                self.findings.append({"rule": "repeated", "kind": "pii", "label": label})
                changed = True
        return _put_back(rows, ["".join(parts) for parts in texts], True) if changed else text

    @staticmethod
    def name_rx(name: str, label: str, whole: str, mine: bool, ph: str):
        """Finds a name wherever it stands, or, when the name could be an ordinary word, only
        where it can't be one: a folder's name, before an @, in a GitHub address. None when it
        isn't worth looking for. whole is the trace's text, where paths already say ph."""
        if PLACEHOLDER.search(name) or len(name) < 2:
            return None
        dashed = re.sub(r"[^A-Za-z0-9]", "-", name)  # how Claude Code writes it in a folder's name
        n = "(?:" + "|".join(re.escape(x) for x in dict.fromkeys((name, dashed))) + ")"
        if label != "USER":
            words = [re.escape(w) for w in name.split()]
            return re.compile(r"(?<![A-Za-z0-9])" + (r"[ ._\-]?".join(words) if len(words) > 1 else n) + r"(?![A-Za-z0-9])", re.I)
        after = (r"^-home-", r"^-Users-", r"[\s/\\\"'=]-home-", r"[\s/\\\"'=]-Users-", r"--Users-", r"%2Fhome%2F", r"%2FUsers%2F")
        sure = lambda n: "|".join([f"(?<={x}){n}(?![A-Za-z0-9])" for x in after]
                                  + [r"(?<![A-Za-z0-9.\-])" + n + r"(?=@[A-Za-z0-9\[])", r"(?<=github\.com[/:])" + n + "(?=/)",
                                     # a bundle or a local domain: com.ana.hub, local.ana.app
                                     r"(?:(?<=com\.)|(?<=org\.)|(?<=net\.)|(?<=io\.)|(?<=dev\.)|(?<=app\.)|(?<=local\.)|(?<=lan\.))" + n + r"(?=\.)"])
        if len(name) < 5 or name.lower() in SERVICE_USERS:
            return re.compile(sure(n))
        # /home/settings may be a page of a site. A home folder has dotfiles in it, or its name
        # is used as a person's: as an owner in `ls -l`, or in one of the places above.
        at = f"(?:{n}|{re.escape(ph)})"
        home = (sure(at), r"[/\\]home[/\\]+" + at + r"[/\\]+\.", r"(?<![\w.\-])/Users/" + at, r"[A-Za-z]:\\+Users\\+" + at,
                r"(?<![^\s\"])" + at + " +" + at + r"(?!\S)")
        if not mine and not re.search("|".join(home), whole):
            return None
        return re.compile(r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))" + n + r"(?![A-Za-z0-9])", re.I)


_WHOLE = object()


def _json_rows(text: str):
    """JSONL rows, or [_WHOLE, obj] for one JSON document, or None."""
    rows = _lines(text)
    if rows:
        return rows
    try:
        return [_WHOLE, json.loads(text)]
    except (TypeError, ValueError):
        return None


_DATA_URL = re.compile(r"data:image/[\w.+\-]{1,40}(?:;[\w.=\-]{1,60}){0,4},[A-Za-z0-9+/=_%\-]*")
_BASE64 = re.compile(r"[A-Za-z0-9+/=_\-]*")


def _is_blob(k: str, v: str, o: dict) -> bool:
    """A picture's bytes. The rules read text; base64 would only cost time and set
    them off by accident."""
    if v.startswith("data:image/"):  # the whole of it, or a key in the text after a picture would pass unread
        return _DATA_URL.fullmatch(v) is not None
    if k != "data" or not _BASE64.fullmatch(v):
        return False
    kind = o.get("type") if k == "data" and "/" in str(o.get("type") or "") else (
        o.get("media_type") or o.get("mimeType") or o.get("mime_type") or o.get("mime"))
    return isinstance(kind, str) and kind.startswith("image/")


# A trace's own structure. A model that looks for names reads none of it and may replace
# none of it: "user" is a role, not a person, and a tool call's id has to stay its id.
_STRUCTURE = {"harness", "id", "model", "toolCallId"}
_FIXED = {"type", "role", "attachments"}  # never text: replacing "user" must not unmake a role
_JSON_STYLES = ({"ensure_ascii": False}, {"ensure_ascii": False, "separators": (",", ":")}, {}, {"separators": (",", ":")})


def _nested(s: str):
    """(object, how it was written) when a string is itself JSON, as a tool call's
    arguments and many tool results are, and writing it back gives the same string."""
    if len(s) < 2 or s[0] not in "{[" or s[-1] not in "}]" or len(s) > 4_000_000:
        return None
    try:
        o = json.loads(s)
    except (ValueError, RecursionError):
        return None
    for style in _JSON_STYLES:
        if json.dumps(o, **style) == s:
            return o, style
    return None


def _map_text(o, fn, path=(), free=False, depth=0, everywhere=False):
    """o with fn(text, path) in place of each piece of text a person or an agent wrote,
    in reading order. JSON inside a string is opened, so its text is read with its
    escapes decoded, and written back the way it was. free: inside such JSON, where
    every key is somebody's own and none is the trace's structure. everywhere: ids,
    tool names and the model's name count as text too, for a person who asks to have
    a string taken out."""
    if isinstance(o, str):
        inner = _nested(o) if depth < 2 else None
        if inner is None:
            return fn(o, path)
        return json.dumps(_map_text(inner[0], fn, path, True, depth + 1, everywhere), **inner[1])
    if isinstance(o, list):
        return [_map_text(x, fn, path + (i,), free, depth, everywhere) for i, x in enumerate(o)]
    if isinstance(o, dict):
        def keep(k, v):  # a picture's bytes, the trace's structure, or a tool's name
            if isinstance(v, str) and _is_blob(k, v, o):
                return True
            return not free and (k in _FIXED or (not everywhere and (k in _STRUCTURE or (k == "name" and "arguments" in o))))
        return {k: v if keep(k, v) else _map_text(v, fn, path + (k,), free, depth, everywhere) for k, v in o.items()}
    return o


def _text_fields(text: str, everywhere: bool = False):
    """(rows, fields). fields is every piece of text in a trace as [(row, path, text)],
    in reading order; rows is what _put_back needs. Text that isn't JSON is one field."""
    rows = _json_rows(text)
    if rows is None:
        return None, [(0, (), text)]
    fields = []
    for i, row in enumerate(rows[1:] if rows[0] is _WHOLE else rows):
        _map_text(row, lambda s, p: fields.append((i, p, s)) or s, everywhere=everywhere)
    return rows, fields


def _put_back(rows, texts: list[str], everywhere: bool = False) -> str:
    """The trace again, with texts where _text_fields found its fields."""
    if rows is None:
        return texts[0]
    it = iter(texts)
    put = lambda row: json.dumps(_map_text(row, lambda _s, _p: next(it), everywhere=everywhere), ensure_ascii=False)
    return put(rows[1]) if rows[0] is _WHOLE else "\n".join(put(r) for r in rows) + "\n"


def _number(o, depth: int) -> str | None:
    """A number as text, long enough to be a phone, a card or an id. Only in JSON that stood in a
    string, like a tool's result: what a trace's own numbers say isn't anybody's."""
    s = json.dumps(o) if depth and type(o) in (int, float) else ""
    return s if len(s) >= 7 else None


def _map_strings(o, fn, prefix="", depth=0):
    """o with fn in place of every string. A string value is read with its key, as `key=value`.
    A string that is JSON itself, as a tool call's arguments are, is opened first (see _nested):
    in the file an agent writes with a tool, a key at the start of a line follows a \\n. A number
    in it is read too, and becomes a string when it is replaced."""
    if isinstance(o, str):
        inner = _nested(o) if depth < 2 else None
        return fn(o, prefix) if inner is None else json.dumps(_map_strings(inner[0], fn, "", depth + 1), **inner[1])
    if isinstance(o, list):
        return [_map_strings(x, fn, "", depth) for x in o]
    if isinstance(o, dict):
        return {fn(k): v if isinstance(v, str) and _is_blob(k, v, o) else _map_strings(v, fn, k + "=", depth) for k, v in o.items()}
    n = _number(o, depth)
    now = fn(n, prefix) if n else n
    return o if now == n else now


def _strings(o, prefix="", depth=0):
    """Every string in o, as _map_strings reads them."""
    if isinstance(o, str):
        inner = _nested(o) if depth < 2 else None
        if inner is None:
            yield prefix + o
        else:
            yield from _strings(inner[0], "", depth + 1)
    elif isinstance(o, list):
        for x in o:
            yield from _strings(x, "", depth)
    elif isinstance(o, dict):
        for k, v in o.items():
            yield k
            if not (isinstance(v, str) and _is_blob(k, v, o)):
                yield from _strings(v, k + "=", depth)
    elif _number(o, depth):
        yield prefix + _number(o, depth)


def scan_secrets(text: str) -> list[dict]:
    """Server-side gate: secrets that survived redaction. JSON is checked
    string by string, after decoding escapes, the same way it's redacted."""
    rows = _json_rows(text)
    if rows is None:
        chunks = [(1, text)]
    elif rows and rows[0] is _WHOLE:
        chunks = [(1, "\n".join(_strings(rows[1])))]
    else:
        chunks = [(i, "\n".join(_strings(r))) for i, r in enumerate(rows, 1)]
    hits = []
    for base, chunk in chunks:
        for start, _end, _v, rule in find(chunk, kinds=("secret",)):
            line = base if rows is not None else chunk.count("\n", 0, start) + 1
            hits.append({"rule": rule["id"], "label": rule["label"], "line": line})
            if len(hits) >= 20:
                return hits
    return hits


# ---------------------------------------------------------------------------
# The privacy model. It runs on this machine: a session is never sent anywhere to
# be cleaned. jonathanli/commontraces-redactor, trained for coding-agent traces, unless
# another is chosen.
# ---------------------------------------------------------------------------
MODEL_LABELS = {
    "private_person": "PERSON", "private_email": "EMAIL", "private_phone": "PHONE",
    "private_address": "ADDRESS", "private_url": "URL", "private_date": "DATE",
    "account_number": "ACCOUNT", "secret": "SECRET",
}


MODEL_CUTOFF = 0.85  # a flag scored under this is left alone
# A picture's base64, or any other long run with no break in it. The model doesn't
# read these and nothing is replaced inside them.
PACKED = re.compile(r"([A-Za-z0-9+/=_-]{512,})")
_CLF = None


def _join_tags(tokens: list[dict]) -> list[dict]:
    """The model's token tags as whole entities: [{"start", "end", "label", "score"}].

    It tags each token B-, I-, E- or S- (begins, inside, ends, single). The pipeline's
    own grouping only knows B- and I-, so it cut every entity before its last token:
    "Maren Halvorsen" came back as "Maren Halvors" and "en", and since only whole
    words are replaced, neither piece ever was. The score is the tokens' mean."""
    spans, cur = [], None
    for t in tokens:
        tag, _, name = t["entity"].partition("-")
        if not name:
            continue
        if cur and cur["label"] == name and tag in ("I", "E") and t["index"] == cur["last"] + 1:
            cur["end"], cur["last"] = t["end"], t["index"]
            cur["scores"].append(float(t["score"]))
        else:
            if cur:
                spans.append(cur)
            cur = {"start": t["start"], "end": t["end"], "label": name, "last": t["index"], "scores": [float(t["score"])]}
        if tag in ("E", "S"):
            spans.append(cur)
            cur = None
    if cur:
        spans.append(cur)
    return [{"start": s["start"], "end": s["end"], "label": s["label"], "score": sum(s["scores"]) / len(s["scores"])}
            for s in spans]


# Agents and models that the privacy model takes for people. Nearly every trace names one.
# Devin is left off: it is as likely a colleague's first name, and a missed name costs more.
NOT_PEOPLE = {"claude", "claude code", "codex", "gemini", "copilot", "cursor", "cline", "goose", "qwen", "aider",
              "chatgpt", "gpt", "grok", "sonnet", "opus", "haiku", "anthropic", "openai"}
_PAIRS = {")": "(", "]": "[", "}": "{", ">": "<"}
_OPENERS = {v: k for k, v in _PAIRS.items()}


def _tighten(text: str, a: int, b: int) -> tuple[int, int]:
    """text[a:b] without what the model left round a tag: space, the comma or full stop
    that goes on with the sentence, a quote or a bracket that nothing in it pairs with.
    "https://x.dev/)" is the link and not the bracket; "(415) 555-0182" keeps both."""
    while a < b:
        first, last = text[a], text[b - 1]
        if first.isspace() or (first in "\"'`" and text.count(first, a, b) % 2) or (
                first in _OPENERS and text.count(first, a, b) > text.count(_OPENERS[first], a, b)):
            a += 1
        elif last.isspace() or last in ".,;:!?" or (last in "\"'`" and text.count(last, a, b) % 2) or (
                last in _PAIRS and text.count(last, a, b) > text.count(_PAIRS[last], a, b)):
            b -= 1
        else:
            break
    return a, b


# What a model may tag that the cli still leaves in, by the model's own label. Most
# places, links and company names in a session are public, and a trace with all of them
# gone is no use to anyone. Those marked True go in the review file instead, where a
# person or their agent decides.
MODEL_LEAVES = {"ORG": ("a company or organisation", True), "LOCATION": ("a place", True), "URL": ("a link or a host", True),
                "DATETIME": ("a date or a time", False), "MISC": ("a detail about a person, like a job title", False)}


def model_kept(value: str, label: str, names=(), raw: str = "") -> str | None:
    """Why the cli leaves in a value the model tagged, whatever its score, or None when
    it would replace it. label is the placeholder's (PERSON, ...), raw is the model's
    own, and names are the words the trace itself is made of (see structural_names)."""
    if raw in MODEL_LEAVES:
        return f"{MODEL_LEAVES[raw][0]}: most are public, so these stay in unless you take one out"
    if label == "DATE":
        return "dates stay in"
    if value in names:
        return "a word the trace itself uses, like a tool's name"
    if label == "PERSON" and value.lower() in NOT_PEOPLE:
        return "the name of an agent or a model"
    return Redactor.unsafe_value(value)


def model_spans(text: str, chunk: int = 6000, progress=None, margin: int = 200) -> list[dict]:
    """Everything the model tags in a piece of plain text, whatever its
    score, in order: [{"start", "end", "label", "score"}]. label is the model's own
    (private_person, ...). The model reads chunk characters at a time with margin more
    on each side, so what stands at a seam is read whole, with its surroundings."""
    global _CLF
    if model_plan()["kind"] == "onnx":
        return onnx_spans(text, progress)
    if _CLF is None:
        from transformers import pipeline  # optional dependency
        _CLF = pipeline("token-classification", model=pii_model(), aggregation_strategy="none", device=_device())
    out = []
    blank = PACKED.sub(lambda m: " " * len(m.group(0)), text)  # same length, so places still match
    for i in range(0, len(text), chunk):
        lo = max(0, i - margin)
        part = blank[lo:i + chunk + margin]
        for s in _join_tags(_CLF(part) if part.strip() else []):
            a, b = _tighten(text, lo + s["start"], lo + s["end"])
            if a < b and i <= a < i + chunk:  # one that starts in a margin belongs to the chunk beside this one
                out.append({"start": a, "end": b, "label": s["label"], "score": s["score"]})
        if progress:
            progress(min(i + chunk, len(text)), len(text))
    return out


def model_fields(text: str, chunk: int = 6000, progress=None) -> tuple[list, list[dict]]:
    """What the model tags in a trace, read the way a person reads it: one field at a
    time, as text with its escapes decoded, and none of the file's keys, ids and roles.
    Read as raw JSONL it tagged tool-call ids as secrets. Read with its neighbours, a
    message lost its street address to the code in the tool call after it.

    Returns (fields, tags). fields is [(row, path, text)], every piece of text in the
    trace. tags is [{"field", "start", "end", "label", "score", "text"}], where start
    and end are places in that field's text and nothing is left out for a low score.
    This is the model's whole answer, for a page or an agent to go through."""
    _rows, fields = _text_fields(text)
    total, done, tags = sum(len(f[2]) for f in fields), 0, []
    for i, (_row, _path, s) in enumerate(fields):
        if len(s.strip()) >= 3:  # nothing shorter is ever replaced
            step = (lambda n, _all, base=done: progress(base + n, total)) if progress else None
            tags += [{"field": i, "start": x["start"], "end": x["end"], "label": x["label"], "score": x["score"],
                      "text": s[x["start"]:x["end"]]} for x in model_spans(s, chunk, step)]
        done += len(s)
    if progress:
        progress(total, total)
    return fields, tags


# The model reads a trace's text and not its keys, but text still says `Bash` and
# `user`, and the model takes those for people. They are left in.
_EDGE = " \t\r\n\"'\\.,;:!?()[]{}<>"  # for a tag given as a place in the file as it is written
_STS_WORDS = {"session", "message", "user", "assistant", "tool", "system", "type", "role", "content", "reasoningContent",
              "toolCalls", "toolCallId", "function", "name", "arguments", "attachments", "data", "file", "model", "harness"}


def structural_names(text: str) -> set[str]:
    """Words that are part of the trace's own shape: field names, and the names of the
    tools and the model it used. `Bash` is not a person."""
    names = set(_STS_WORDS)
    for r in _lines(text) or []:
        m = r.get("message") if isinstance(r, dict) else None
        if isinstance(m, dict):
            names.update(n for n in [m.get("model")] + [(c.get("function") or {}).get("name") for c in m.get("toolCalls") or []
                                                        if isinstance(c, dict)] if isinstance(n, str))
        elif isinstance(r, dict) and r.get("type") == "session":
            names.update(v for v in r.values() if isinstance(v, str))
    return names


def model_findings(text: str, spans: list[dict], threshold: float | None = None) -> tuple[list[tuple[str, str]], list[dict]]:
    """What the model tagged, sorted into what gets replaced, [(value, label)], and what
    is left in for a person or their agent to look at, [{"text", "label", "score",
    "times", "why"}], highest score first. spans are model_fields' tags; one without
    its "text" is a place in the file as it is written."""
    names = structural_names(text) if text[:1] == "{" else set()
    threshold = model_cutoff() if threshold is None else threshold
    sure, unsure = {}, {}
    for s in spans:
        value = s["text"] if "text" in s else text[s["start"]:s["end"]].strip(_EDGE)
        label = placeholder_label(s["label"])
        why = None
        if s["label"] in MODEL_LEAVES:
            what, listed = MODEL_LEAVES[s["label"]]
            if not listed or s["score"] < threshold or model_kept(value, label, names):
                continue
            why = f"tagged as {what}. These stay in, since most are public: take it out if this one is private"
        elif model_kept(value, label, names):
            continue  # dates are everywhere in a log, and the rest can't be told from noise
        elif s["score"] >= threshold:
            sure[(value, label)] = True
            continue
        why = why or f"scored {s['score']:.2f}, under the {threshold} it takes to be replaced"
        u = unsure.setdefault(value, {"text": value, "label": label, "score": 0.0, "times": 0, "why": why})
        u["score"], u["times"] = max(u["score"], round(float(s["score"]), 2)), u["times"] + 1
    taken = {v for v, _ in sure}
    return list(sure), sorted((u for v, u in unsure.items() if v not in taken), key=lambda u: -u["score"])


def model_values(text: str, threshold: float | None = None, chunk: int = 6000) -> list[tuple[str, str]]:
    """What the cli replaces on the model's word: (value, label) for each tag scored at
    least threshold, without what model_kept leaves in."""
    return model_findings(text, model_fields(text, chunk)[1], threshold)[0]


# Which model, and where it runs. Its libraries are big, so they get a folder of their
# own (`commontraces model install`) and the model runs there as a second process. If
# they're already installed beside the cli, it runs in this one.
#
# There are two kinds. One is a token classifier saved as ONNX, read with onnxruntime: a
# few hundred MB all told, and quick on a CPU. Ours is that kind. The other is read with
# torch and transformers, like openai/privacy-filter: 2.7 GB and about 1 GB of libraries.
DEFAULT_MODEL = "jonathanli/commontraces-redactor"
# Models whose files are known, so nothing has to be looked up to plan for them. Ours is
# fetched at one commit of its repository: what runs on your machine is the version this
# release was tested with, and a change to the repository can't swap it for another.
KNOWN_MODELS = {
    DEFAULT_MODEL: {"kind": "onnx", "file": "model.small.onnx", "bytes": 94_780_617,
                    "revision": "b3b3e72a429c14e78947e14bd5f6d1314a08b7a6"},
    "openai/privacy-filter": {"kind": "torch", "file": None, "bytes": 2_669_000_000},
}
KNOWN_MODELS["jonathanli/pii-trace-redactor-l6"] = KNOWN_MODELS[DEFAULT_MODEL]  # the repository's name before it was public
ONNX_CUTOFF = 0.5   # an ONNX model's tag is replaced from here up: more likely private than not
ONNX_FLOOR = 0.2    # and from here up it's listed for review
NEEDS = {"torch": ("transformers", "torch"), "onnx": ("onnxruntime", "tokenizers", "numpy", "huggingface_hub")}
_PLANS: dict = {}
_ONNX = None


def pii_model() -> str:
    """The model that reads for names and the like: a Hugging Face repo or a folder.
    `commontraces model use <name>` sets it; COMMONTRACES_PII_MODEL sets it for one run."""
    return os.environ.get("COMMONTRACES_PII_MODEL") or load_config().get("model") or DEFAULT_MODEL


def _hub_files(name: str) -> dict:
    """A Hugging Face repo's files and their sizes. A private repo needs your login there."""
    import urllib.parse
    req = urllib.request.Request(f"https://huggingface.co/api/models/{urllib.parse.quote(name, safe='/')}?blobs=true")
    token = os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN")
    if not token:  # where `hf auth login` leaves it, found the way huggingface_hub finds it
        home = os.environ.get("HF_HOME") or os.path.join(
            os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"), "huggingface")
        try:
            with open(os.environ.get("HF_TOKEN_PATH") or os.path.join(home, "token"), encoding="utf-8") as f:
                token = f.read().strip()
        except OSError:
            token = None
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return {x["rfilename"]: x.get("size") or 0 for x in json.load(r).get("siblings") or []}
    except (OSError, ValueError) as e:
        raise RuntimeError(f"couldn't look up {name} on Hugging Face ({e}). A private repo needs your login there: "
                           "`hf auth login`, or set HF_TOKEN") from None


def model_plan(name: str | None = None) -> dict:
    """How a model is run: {"kind": "onnx" or "torch", "file": its ONNX file, "bytes": the
    download}. A repo with an ONNX file and no torch weights is the first kind. Looked up
    once and remembered."""
    name = name or pii_model()
    if name in KNOWN_MODELS:
        return dict(KNOWN_MODELS[name])
    if name in _PLANS:
        return _PLANS[name]
    known = cache_dir() / "models.json"
    try:
        seen = json.loads(known.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        seen = {}
    if os.path.isdir(name):
        files = {f: os.path.getsize(os.path.join(name, f)) for f in os.listdir(name)}
    elif name in seen:
        _PLANS[name] = seen[name]
        return seen[name]
    else:
        files = _hub_files(name)
    onnx = next((f for f in ("model.int8.onnx", "model_quantized.onnx", "model.onnx") if f in files), None) or \
        next((f for f in sorted(files) if f.endswith(".onnx") and "/" not in f), None)
    weights = next((f for f in ("model.safetensors", "pytorch_model.bin") if f in files), None)
    if onnx and not weights and "tokenizer.json" in files:
        plan = {"kind": "onnx", "file": onnx, "bytes": files[onnx] + files["tokenizer.json"]}
    else:
        plan = {"kind": "torch", "file": None, "bytes": files.get(weights, 0)}
    _PLANS[name] = plan
    if not os.path.isdir(name):
        try:
            known.parent.mkdir(parents=True, exist_ok=True)
            known.write_text(json.dumps(dict(seen, **{name: plan})), encoding="utf-8")
        except OSError:
            pass
    return plan


def model_cutoff() -> float:
    """The score from which a tag is replaced. openai/privacy-filter flags a lot of
    harmless text, so it has to be surer. COMMONTRACES_PII_CUTOFF sets it for one run."""
    if os.environ.get("COMMONTRACES_PII_CUTOFF"):
        return float(os.environ["COMMONTRACES_PII_CUTOFF"])
    try:
        return ONNX_CUTOFF if model_plan()["kind"] == "onnx" else MODEL_CUTOFF
    except RuntimeError:
        return MODEL_CUTOFF


def _device():
    """A graphics card when there is one, since the model is slow on a CPU.
    COMMONTRACES_DEVICE names another, like mps on a Mac."""
    if os.environ.get("COMMONTRACES_DEVICE"):
        return os.environ["COMMONTRACES_DEVICE"]
    try:
        import torch
        return 0 if torch.cuda.is_available() else "cpu"
    except Exception:
        return "cpu"


def placeholder_label(name: str) -> str:
    """The placeholder a model's label becomes. openai/privacy-filter's are in
    MODEL_LABELS; another model's are matched by what the label says."""
    if name in MODEL_LABELS:
        return MODEL_LABELS[name]
    n = name.lower()
    for word, label in (("mail", "EMAIL"), ("phone", "PHONE"), ("user", "USER"), ("ip", "IP"), ("address", "ADDRESS"),
                        ("location", "ADDRESS"), ("url", "URL"), ("birth", "BIRTHDATE"), ("dob", "BIRTHDATE"), ("date", "DATE"),
                        ("secret", "SECRET"), ("password", "SECRET"), ("key", "SECRET"), ("token", "SECRET"),
                        ("account", "ACCOUNT"), ("card", "ACCOUNT"), ("iban", "ACCOUNT"), ("ssn", "ACCOUNT"),
                        ("financ", "ACCOUNT"), ("org", "COMPANY"), ("company", "COMPANY"), ("person", "PERSON"), ("name", "PERSON")):
        if (n.startswith("ip") and word == "ip") or (word != "ip" and word in n):
            return label
    return re.sub(r"[^A-Z]+", "_", n.upper()).strip("_")[:20] or "PRIVATE"


# Reading with an ONNX model. The text is cut into the model's tokens and read 510 at a
# time, each window lapping the one before, and a token is believed by the window it
# stands nearest the middle of. Each token gets a chance of being private (one minus the
# chance of "O") and its likeliest label. Neighbouring tokens with one label make a tag.
_GLUE = (" ", "-", ".", "_", "@", "/", ":", "+", ",")


def _onnx_load():
    global _ONNX
    if _ONNX is None:
        import numpy as np  # optional dependencies, like torch for the other kind
        import onnxruntime as ort
        from tokenizers import Tokenizer
        name, plan = pii_model(), model_plan()
        folder = name
        if not os.path.isdir(name):
            # Hugging Face's library warns anyone without a login there. Ours is public and needs none.
            os.environ.setdefault("HF_HUB_VERBOSITY", "error")
            from huggingface_hub import snapshot_download
            want, rev, folder = [plan["file"], "tokenizer.json", "config.json"], plan.get("revision"), None
            if rev:  # one fixed commit can't change, so a copy on this machine is read without asking the network
                try:
                    folder = snapshot_download(name, revision=rev, allow_patterns=want, local_files_only=True)
                except Exception:
                    folder = None
                if folder and not all(os.path.exists(os.path.join(folder, f)) for f in want):
                    folder = None
            folder = folder or snapshot_download(name, revision=rev, allow_patterns=want)
        tok = Tokenizer.from_file(os.path.join(folder, "tokenizer.json"))
        if not hasattr(tok, "no_truncation"):  # tokenizers 1.0 no longer says where in the text a token stands
            raise RuntimeError("this needs tokenizers older than 1.0: `commontraces model install` puts it in")
        tok.no_truncation()
        tok.no_padding()
        with open(os.path.join(folder, "config.json"), encoding="utf-8") as f:
            cfg = json.load(f)
        labels = [re.sub(r"^[BIES]-", "", cfg["id2label"][str(i)]) for i in range(len(cfg["id2label"]))]
        opt = ort.SessionOptions()
        opt.intra_op_num_threads = int(os.environ.get("COMMONTRACES_THREADS") or min(8, os.cpu_count() or 4))
        opt.log_severity_level = 3
        sess = ort.InferenceSession(os.path.join(folder, plan["file"]), opt, providers=["CPUExecutionProvider"])
        bare, edged = tok.encode("a", add_special_tokens=False).ids, tok.encode("a").ids
        ends = (edged[0], edged[-1]) if len(edged) == len(bare) + 2 else None  # the tokens a text starts and ends with
        room = int(cfg.get("max_position_embeddings") or 512) - (4 if "roberta" in str(cfg.get("model_type")) else 2)
        pad = cfg.get("pad_token_id")
        if pad is None:
            pad = next((i for i in (tok.token_to_id("<pad>"), tok.token_to_id("[PAD]")) if i is not None), 0)
        _ONNX = {"np": np, "tok": tok, "sess": sess, "labels": labels, "ends": ends, "window": max(16, min(510, room)), "pad": pad,
                 "o": labels.index("O") if "O" in labels else 0, "inputs": {i.name for i in sess.get_inputs()}}
    return _ONNX


def _onnx_chances(text: str, progress=None):
    """For each token of text: (where it stands, the chance it's private, its likeliest label)."""
    m = _onnx_load()
    np, wide, lap = m["np"], m["window"], 64
    enc = m["tok"].encode(text, add_special_tokens=False)
    ids, n = np.asarray(enc.ids, dtype=np.int64), len(enc.ids)
    if not n:
        return [], [], []
    probs = np.zeros((n, len(m["labels"])), dtype=np.float32)
    starts = [0]
    while starts[-1] + wide < n:
        starts.append(min(starts[-1] + wide - lap, n - wide))
    edge = 1 if m["ends"] else 0
    size = lambda i: min(wide, n - starts[i])
    order = sorted(range(len(starts)), key=lambda i: -size(i))
    # Eight windows at a time, the longest first, as the model was measured: a model
    # stored in 8 bits answers a little differently depending on what it's read beside.
    for b in range(0, len(order), 8):
        group = order[b:b + 8]
        length = max(size(i) for i in group) + 2 * edge
        x = np.full((len(group), length), m["pad"], dtype=np.int64)
        mask = np.zeros((len(group), length), dtype=np.int64)
        for r, i in enumerate(group):
            seg = ids[starts[i]:starts[i] + wide]
            if edge:
                x[r, 0], x[r, len(seg) + 1] = m["ends"]
            x[r, edge:len(seg) + edge] = seg
            mask[r, :len(seg) + 2 * edge] = 1
        feed = {"input_ids": x, "attention_mask": mask, "token_type_ids": np.zeros_like(x)}
        logits = m["sess"].run(None, {k: v for k, v in feed.items() if k in m["inputs"]})[0]
        for r, i in enumerate(group):
            at, k = starts[i], size(i)
            z = logits[r, edge:k + edge]
            z = z - z.max(-1, keepdims=True)
            e = np.exp(z)
            e /= e.sum(-1, keepdims=True)
            lo = 0 if i == 0 else (starts[i - 1] + wide - at) // 2  # the middle of each window: its neighbours read the rest
            hi = k if i == len(starts) - 1 else k - (at + wide - starts[i + 1]) // 2
            probs[at + lo:at + hi] = e[lo:hi]
        if progress:
            progress(len(text) * min(len(order), b + 8) // len(order), len(text))
    private = 1.0 - probs[:, m["o"]]
    probs[:, m["o"]] = -1.0
    return enc.offsets, private.tolist(), [m["labels"][k] for k in probs.argmax(-1).tolist()]


def _onnx_tags(text: str, places, private, labels, at: float) -> list[dict]:
    """Tags from tokens: neighbours with one label, each private with a chance of at
    least `at`, grown to whole words. A tag's score is its surest token's."""
    runs, cur = [], None
    for (a, b), chance, label in zip(places, private, labels):
        if chance < at or b <= a:
            continue
        while a < b and text[a].isspace():
            a += 1
        if cur and cur["label"] == label and (a <= cur["end"] or (a - cur["end"] <= 1 and text[cur["end"]:a] in _GLUE)):
            cur["end"], cur["score"] = max(cur["end"], b), max(cur["score"], chance)
        else:
            cur = {"start": a, "end": b, "label": label, "score": chance}
            runs.append(cur)
    out = []
    for r in runs:
        a, b, k = r["start"], r["end"], 0
        while a > 0 and text[a - 1].isalnum() and text[a].isalnum() and k < 256:  # a tag never stops inside a word
            a, k = a - 1, k + 1
        k = 0
        while b < len(text) and text[b].isalnum() and text[b - 1].isalnum() and k < 256:
            b, k = b + 1, k + 1
        if out and a <= out[-1]["end"] and (out[-1]["label"] == r["label"] or a < out[-1]["end"]):
            out[-1]["end"], out[-1]["score"] = max(out[-1]["end"], b), max(out[-1]["score"], r["score"])
        elif sum(c.isalnum() for c in text[a:b]) >= 2:
            out.append({"start": a, "end": b, "label": r["label"], "score": r["score"]})
    return out


def onnx_spans(text: str, progress=None) -> list[dict]:
    """Everything an ONNX model tags in a piece of plain text, in order: the same shape
    model_spans gives. What it would replace is scored ONNX_CUTOFF or more; what it only
    half believes is scored under that, for the review file."""
    blank = PACKED.sub(lambda m: " " * len(m.group(0)), text)  # same length, so places still match
    places, private, labels = _onnx_chances(blank, progress) if blank.strip() else ([], [], [])
    sure = _onnx_tags(text, places, private, labels, ONNX_CUTOFF)
    taken = [(s["start"], s["end"]) for s in sure]
    maybe = [s for s in _onnx_tags(text, places, private, labels, ONNX_FLOOR)
             if not any(a < s["end"] and s["start"] < b for a, b in taken)]
    out = []
    for s in sorted(sure + maybe, key=lambda s: s["start"]):
        a, b = _tighten(text, s["start"], s["end"])
        if a < b:
            out.append({"start": a, "end": b, "label": s["label"], "score": round(float(s["score"]), 4)})
    return out


def model_env() -> pathlib.Path:
    return cache_dir() / "model-env"


def model_python() -> str | None:
    """The python in the model's own folder, if what's installed there can run the chosen
    model. A folder made before there were two kinds holds torch."""
    py = model_env() / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not py.exists():
        return None
    try:
        kinds = (model_env() / "kinds").read_text(encoding="utf-8").split()
    except OSError:
        kinds = ["torch"]
    try:
        return str(py) if model_plan()["kind"] in kinds else None
    except RuntimeError:
        return None


def model_here() -> bool:
    import importlib.util
    try:
        return all(importlib.util.find_spec(x) for x in NEEDS[model_plan()["kind"]])
    except (ImportError, ValueError, RuntimeError):
        return False


def model_ready() -> bool:
    return model_here() or bool(model_python())


_PROGRESS: dict = {}
PROGRESS_TO = None  # set by a caller that draws its own bar (the review screen): f(done, total), in characters read


class Stopped(BaseException):
    """Raised from PROGRESS_TO to end a cleaning run nobody is waiting for any more."""


def _model_progress(done: int, total: int):
    """A percentage at the keyboard. And once, for anyone, how long a long one will take:
    the model is slow on a CPU, and an agent waiting on this should know to wait."""
    if PROGRESS_TO:
        return PROGRESS_TO(done, total)
    if os.environ.get("COMMONTRACES_PROGRESS") == "lines":  # find_spans started this Python, for a caller with its own bar
        sys.stderr.write(f"@progress {done} {total}\n")
        sys.stderr.flush()
        return
    now = time.time()
    first = _PROGRESS.setdefault("first", (done, now))
    if "said" not in _PROGRESS and done > first[0] and now - first[1] >= 5:  # a few seconds' reading: one short field says little
        _PROGRESS["said"] = True
        left = (total - done) * (now - first[1]) / (done - first[0])
        if left > 45:
            sys.stderr.write(f"\r  privacy model: about {max(1, round(left / 60))} min to read this session "
                             f"({total // 1024:,} KB) on this machine\n")
    if sys.stderr.isatty():
        sys.stderr.write(f"\r  privacy model: {100 * done // max(1, total)}% " if done < total else "\r" + " " * 26 + "\r")
    sys.stderr.flush()


def find_spans(text: str) -> list[dict]:
    """What the privacy model tags in a trace (see model_fields), wherever the model is installed."""
    _PROGRESS.clear()
    if model_here():
        return model_fields(text, progress=_model_progress)[1]
    py = model_python()
    if not py:
        raise RuntimeError("it isn't installed: `commontraces model install` adds it")
    import subprocess
    import tempfile
    work = tempfile.mkdtemp(prefix="spans-", dir=str(cache_dir()))  # readable by you only, and gone afterwards
    src, dest = os.path.join(work, "in.txt"), os.path.join(work, "out.json")
    try:
        with open(src, "w", encoding="utf-8") as f:
            f.write(text)
        quiet = {"TRANSFORMERS_VERBOSITY": "error", "HF_HUB_DISABLE_PROGRESS_BARS": "1", "TOKENIZERS_PARALLELISM": "false"}
        cmd = [py, os.path.abspath(__file__), "_spans", src, dest]
        env = dict(os.environ, COMMONTRACES_PII_MODEL=pii_model(), PYTHONIOENCODING="utf-8", **quiet)
        if PROGRESS_TO:
            # The caller has the screen: the model says how far it is one line at a time, and
            # anything else it prints is kept for the error message.
            p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace",
                                 env=dict(env, COMMONTRACES_PROGRESS="lines"))
            said = []
            try:
                for line in p.stderr:
                    m = re.match(r"@progress (\d+) (\d+)", line)
                    if m and PROGRESS_TO:
                        PROGRESS_TO(int(m.group(1)), int(m.group(2)))
                    elif not m and line.strip():
                        said.append(line.strip())
            finally:
                if p.poll() is None and sys.exc_info()[0] is not None:
                    p.kill()  # the caller stopped waiting
                p.wait()
            if p.returncode != 0 or not os.path.exists(dest):
                raise RuntimeError("the model stopped with an error" + (": " + said[-1][:300] if said else ""))
        else:
            r = subprocess.run(cmd, stdout=subprocess.DEVNULL, env=env)
            if r.returncode != 0 or not os.path.exists(dest):
                raise RuntimeError("the model stopped with an error (it's printed above)")
        with open(dest, encoding="utf-8") as f:
            return json.load(f)
    finally:
        for x in (src, dest):
            if os.path.exists(x):
                os.unlink(x)
        os.rmdir(work)


def _spans_worker(args: list[str]) -> int:
    """`commontraces _spans in out`: what find_spans runs inside the model's own folder."""
    with open(args[0], encoding="utf-8") as f:
        text = f.read()
    spans = model_fields(text, progress=_model_progress)[1]
    with open(args[1], "w", encoding="utf-8") as f:
        json.dump(spans, f)
    return 0


def model_size(plan: dict) -> str:
    """Roughly what `model install` downloads, in words."""
    total = plan["bytes"] + (1_100_000_000 if plan["kind"] == "torch" else 170_000_000)
    return f"{round(total / 1e9)} GB" if total >= 1.5e9 else f"{max(100, round(total / 1e8) * 100)} MB"


def model_install(say=print) -> bool:
    """Put the libraries the chosen model runs on in a folder of their own, then fetch the model."""
    import shutil
    import subprocess
    try:
        kind = model_plan()["kind"]
    except RuntimeError as e:
        say(str(e)[:1].upper() + str(e)[1:])
        return False
    env, uv = model_env(), shutil.which("uv")
    py = str(env / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
    pip = [uv, "pip", "install", "--quiet", "--python", py] if uv else [py, "-m", "pip", "install", "--quiet"]
    # Linux's usual torch brings gigabytes of graphics-card libraries; the CPU build is far smaller.
    torch = ["torch"] if not sys.platform.startswith("linux") or os.environ.get("COMMONTRACES_GPU") else \
        ["torch", "--index-url", "https://download.pytorch.org/whl/cpu"]
    steps = [] if os.path.exists(py) else [[uv, "venv", "--quiet", str(env)] if uv else [sys.executable, "-m", "venv", str(env)]]
    steps += [pip + torch, pip + ["transformers"]] if kind == "torch" else \
        [pip + ["onnxruntime", "tokenizers<1", "numpy", "huggingface_hub"]]
    say(f"Installing {' and '.join(NEEDS[kind][:2])} into {env}…")
    for step in steps:
        if subprocess.run(step).returncode != 0:
            say("That didn't work: " + " ".join(step))
            if not uv and (not os.path.exists(py) or subprocess.run([py, "-m", "pip", "--version"], capture_output=True).returncode != 0):
                shutil.rmtree(env, ignore_errors=True)  # a folder with no pip in it would fail the same way next time
                say("This Python has no pip to install the model's libraries with. Install uv (https://docs.astral.sh/uv), or on "
                    "Debian and Ubuntu run `sudo apt install python3-venv`. Then run `commontraces model install` again.")
            return False
    try:
        kinds = set((env / "kinds").read_text(encoding="utf-8").split())
    except OSError:
        kinds = {"torch"} if kind != "torch" and (env / "lib").exists() and list(env.glob("lib/*/site-packages/torch")) else set()
    (env / "kinds").write_text(" ".join(sorted(kinds | {kind})), encoding="utf-8")
    say(f"Fetching {pii_model()}…")
    try:
        find_spans("A first line to read, so the model is on this machine before the first upload.")
    except RuntimeError as e:
        say(f"The packages are in, but the model couldn't be loaded: {e}")
        return False
    return True


def model_step(red, text: str, use_model: bool | None) -> tuple[str, dict]:
    """The second pass over a session, after the rules: the privacy model. use_model
    None means "if it's installed". Returns the text with what the model was sure of
    replaced, and a report: which model, and what it tagged but left in, which is
    what a person or their agent should look at."""
    name = pii_model()
    if use_model is False:
        return text, {"name": name, "ran": False, "why": "it was turned off for this run"}
    try:
        if not model_ready():
            raise RuntimeError("it isn't installed: `commontraces model install` adds it")
        spans = find_spans(text)
    except Exception as e:  # not installed, a download that failed, a repo that isn't this kind of model
        if use_model:
            raise SystemExit(f"The privacy model ({name}) couldn't run: {e}")
        return text, {"name": name, "ran": False, "why": str(e)}
    sure, unsure = model_findings(text, spans)
    before = len(red.map)
    out = red.apply_values(text, sure, "privacy-filter")
    return out, {"name": name, "ran": True, "replaced": len(red.map) - before, "unsure": unsure[:300]}


# ---------------------------------------------------------------------------
# gitleaks. The rules at the top know a fixed list of key shapes. gitleaks
# (github.com/gitleaks/gitleaks, MIT) knows a couple of hundred, and it looks for
# what has no shape of its own: a password after `curl -u`, a long random value
# given to something named token. It reads the text on this machine, from a pipe,
# and makes no requests. The cli fetches the release named here the first time it
# cleans a session, and checks the download against these hashes before running it.
# The site runs the same release on every upload and refuses what it still finds.
# COMMONTRACES_GITLEAKS=off turns the pass off; a path there names a copy to run.
# ---------------------------------------------------------------------------
GITLEAKS = "8.30.1"
GITLEAKS_SHA256 = {  # of the release archives, from gitleaks_8.30.1_checksums.txt
    "darwin_arm64.tar.gz": "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
    "darwin_x64.tar.gz": "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
    "linux_arm64.tar.gz": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
    "linux_armv6.tar.gz": "5c2a4ee657a27614e10352bed2b8f1018ef9b05fc6c037cf737776bbe1255766",
    "linux_armv7.tar.gz": "8d39f0d94ba0d774b2282187656fb039a2d82893ec1fd6be7d7121aae759a57d",
    "linux_x32.tar.gz": "a87ba11adab22b4d6c6ea28b2da60f09154d5c2fdb44d4b07015d1e0433daecb",
    "linux_x64.tar.gz": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    "windows_arm64.zip": "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f",
    "windows_x32.zip": "190ad53db301eec3e90afe3a1a75270768b8ebf89e731345e19421c32c1ae1a1",
    "windows_x64.zip": "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
}
GITLEAKS_URL = "https://github.com/gitleaks/gitleaks/releases/download/v{v}/gitleaks_{v}_{asset}"
_GITLEAKS_TRIED: set = set()  # a fetch is tried once a run


def gitleaks_asset() -> str | None:
    """The release archive for this machine, or None when gitleaks isn't built for it."""
    import platform
    system = {"linux": "linux", "darwin": "darwin", "win32": "windows"}.get(sys.platform)
    cpu = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64", "aarch64": "arm64", "armv7l": "armv7",
           "armv6l": "armv6", "i386": "x32", "i686": "x32", "x86": "x32"}.get(platform.machine().lower())
    name = f"{system}_{cpu}.{'zip' if system == 'windows' else 'tar.gz'}"
    return name if name in GITLEAKS_SHA256 else None


def gitleaks_file() -> pathlib.Path:
    return cache_dir() / "gitleaks" / GITLEAKS / ("gitleaks.exe" if os.name == "nt" else "gitleaks")


def gitleaks_off() -> bool:
    return os.environ.get("COMMONTRACES_GITLEAKS", "").strip().lower() in ("off", "0", "no", "false")


def gitleaks_bin() -> str | None:
    """The gitleaks this machine runs: the copy COMMONTRACES_GITLEAKS names, or the one
    the cli fetched. One that happens to be on PATH isn't used: the site runs this
    release, and another could disagree with it about what a secret is."""
    named = os.environ.get("COMMONTRACES_GITLEAKS", "").strip()
    if gitleaks_off():
        return None
    if named:
        return named if os.path.isfile(named) else None
    return str(gitleaks_file()) if gitleaks_file().is_file() else None


def gitleaks_install() -> str:
    """Fetch the release, check it against its hash, and keep the one file in it that
    runs. Returns where that is, or raises RuntimeError saying why it couldn't."""
    import io
    asset = gitleaks_asset()
    if not asset:
        raise RuntimeError("gitleaks isn't built for this kind of machine")
    req = urllib.request.Request(GITLEAKS_URL.format(v=GITLEAKS, asset=asset), headers={"User-Agent": f"commontraces/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = r.read(64 * 2 ** 20)
    except (OSError, ValueError) as e:
        raise RuntimeError(f"it couldn't be fetched from github.com ({e})")
    if hashlib.sha256(data).hexdigest() != GITLEAKS_SHA256[asset]:
        raise RuntimeError("the download didn't match its checksum, so it wasn't kept")
    try:
        if asset.endswith(".zip"):
            import zipfile
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                body = z.read("gitleaks.exe")
        else:
            import tarfile
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
                body = t.extractfile("gitleaks").read()
    except Exception as e:  # the hash matched, so this is a release laid out some other way
        raise RuntimeError(f"the download wasn't laid out as expected ({type(e).__name__})")
    dest = gitleaks_file()
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(f"{dest.name}.{os.getpid()}.part")
    with open(part, "wb") as f:
        f.write(body)
    os.chmod(part, 0o755)
    os.replace(part, dest)
    return str(dest)


def gitleaks_ready() -> tuple[bool, str]:
    """(whether gitleaks can run here, and why not). Fetches it the first time it's
    wanted: once a run, and not again for an hour after a fetch that failed, so a
    machine with no network waits once."""
    if gitleaks_off():
        return False, "it's turned off (COMMONTRACES_GITLEAKS)"
    if gitleaks_bin():
        return True, ""
    if os.environ.get("COMMONTRACES_GITLEAKS", "").strip():
        return False, "COMMONTRACES_GITLEAKS names a file that isn't there"
    if os.environ.get("COMMONTRACES_OFFLINE"):
        return False, "it isn't on this machine yet and COMMONTRACES_OFFLINE is set: `commontraces gitleaks` fetches it"
    failed = gitleaks_file().parent / "failed"
    try:
        why = failed.read_text(encoding="utf-8") if time.time() - failed.stat().st_mtime < 3600 else ""
    except OSError:
        why = ""
    if why or GITLEAKS in _GITLEAKS_TRIED:
        return False, why or "it couldn't be fetched"
    _GITLEAKS_TRIED.add(GITLEAKS)
    if not PROGRESS_TO and sys.stderr.isatty():
        sys.stderr.write(f"Fetching gitleaks {GITLEAKS} (8 MB, one time). It looks for secrets on this machine.\n")
    try:
        gitleaks_install()
        return True, ""
    except RuntimeError as e:
        try:
            failed.parent.mkdir(parents=True, exist_ok=True)
            failed.write_text(str(e), encoding="utf-8")
        except OSError:
            pass
        return False, str(e)


def gitleaks_view(text: str) -> tuple[str, list[int], list[str], list[str]]:
    """(what gitleaks reads, the trace's row for each line of that, each field's text,
    and for each line the name that was put in front of it). Every piece of text goes
    in after the name of the field it stood under, so a value under "api_key" reads as
    something given to api_key, as it would in a file."""
    rows, fields = _text_fields(text)
    out, row_of, lead = [], [], []
    for i, path, t in fields:
        key = next((k for k in reversed(path) if isinstance(k, str)), "")
        out.append(f"{key}: {t}" if key else t)
        more = t.count("\n")
        row_of += [i + 1] * (more + 1) if rows is not None else range(len(row_of) + 1, len(row_of) + more + 2)
        lead += [f"{key}: " if key else ""] + [""] * more
    return "\n".join(out), row_of, [f[2] for f in fields], lead


def _gitleaks_token(line: str, hit: dict, first: bool) -> str:
    """What stands in the text where gitleaks found a secret after decoding it: the
    base64 or hex it was packed in. Its columns count bytes, and from the second line
    on they are one more than they should be, so take the whole run they land in."""
    raw = line.encode("utf-8")
    a = max(0, int(hit.get("StartColumn") or 1) - (1 if first else 2))
    b = min(len(raw), max(a + 1, int(hit.get("EndColumn") or a + 1) - (0 if first else 1)))
    stop = b" \t\r\n\"'`,;()[]{}<>"
    while a > 0 and raw[a - 1] not in stop:
        a -= 1
    while b < len(raw) and raw[b] not in stop:
        b += 1
    return raw[a:b].decode("utf-8", "ignore").strip()


def _gitleaks_value(rule: str, value: str) -> str:
    """The string to take out for one finding. gitleaks reports `curl -u 'name:password'`
    quotes and all. The password is the secret, and it is often written again with no
    curl near it, so a password long enough to be safe to look for is taken out by
    itself, everywhere. A short one goes with its name, where it was found."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    if rule == "curl-auth-user" and ":" in value:
        password = value.split(":", 1)[1].strip("'\"")
        if len(password) >= 8 and not password.startswith("$"):
            return password
    return value


# A placeholder cut in two, like "/home/[USER_": taking that out would leave half of one behind.
_HALF_PLACEHOLDER = re.compile(r"\[[A-Z][A-Z_]*\d*$|^[A-Z_]*_\d+\]")


def gitleaks_hits(text: str) -> list[dict]:
    """[{rule, value, line, replace}] for each thing gitleaks flags in a trace's text.
    gitleaks runs as it ships, with every one of its rules, and nothing it flags is
    dropped here, except a finding that is only placeholders: that secret is already gone.

    value is the text as it stands in the trace, and line is the trace's row. replace
    says whether the cli can take the value out everywhere by itself. It can't when the
    value is under 6 characters (that would cut into ordinary words) or can't be found
    in the text as gitleaks gave it. Those stay, and block the upload until a person
    has edited the file. Raises RuntimeError when gitleaks isn't here or stops with an error."""
    import subprocess
    exe = gitleaks_bin()
    if not exe:
        raise RuntimeError("gitleaks isn't on this machine")
    view, row_of, texts, lead = gitleaks_view(text)
    if not view.strip():
        return []
    cmd = [exe, "stdin", "--no-banner", "--exit-code", "0", "--log-level", "error", "--ignore-gitleaks-allow",
           "--report-format", "json", "--report-path", "-"]
    try:
        r = subprocess.run(cmd, input=view.encode("utf-8"), capture_output=True, timeout=max(120, len(view) // 100_000))
    except (OSError, subprocess.SubprocessError) as e:
        raise RuntimeError(f"gitleaks couldn't be run ({type(e).__name__})")
    try:
        found = json.loads(r.stdout.decode("utf-8", "replace") or "[]") or []
    except ValueError:
        found = None
    if r.returncode != 0 or not isinstance(found, list):
        raise RuntimeError("gitleaks stopped with an error" + (": " + r.stderr.decode("utf-8", "replace").strip()[-200:] if r.stderr.strip() else ""))
    lines, out, seen = None, [], set()
    for h in found:
        if not isinstance(h, dict):
            continue
        n = int(h.get("StartLine") or 1)
        rule = str(h.get("RuleID") or "gitleaks")
        value = _gitleaks_value(rule, h.get("Secret") or "")
        here = lambda v: bool(v) and any(v in t for t in texts)  # noqa: E731
        if not here(value) and 0 < n <= len(lead) and lead[n - 1]:
            # It starts in the name that was put in front of the text: the rest is the trace's own.
            for k in range(len(lead[n - 1]), 0, -1):
                if value.startswith(lead[n - 1][-k:]) and here(value[k:]):
                    value = value[k:]
                    break
        if not here(value):  # found after decoding: take what stands there
            lines = lines or view.split("\n")
            token = _gitleaks_token(lines[n - 1], h, n == 1) if 0 < n <= len(lines) else ""
            value = token if here(token) else value
        if value and not re.sub(r"[\W_]+", "", PLACEHOLDER.sub("", value)):
            continue  # nothing but placeholders: the secret that stood there is already gone
        row = row_of[n - 1] if 0 < n <= len(row_of) else 1
        if (rule, value, row) not in seen:
            seen.add((rule, value, row))
            out.append({"rule": rule, "value": value, "line": row,
                        "replace": len(value) >= 6 and here(value) and not _HALF_PLACEHOLDER.search(value)})
    return out


def gitleaks_step(red, text: str) -> tuple[str, dict]:
    """The pass after the rules. Returns the text with what gitleaks found replaced,
    and a report: whether it ran, how many values it took out, and the rows where it
    still finds something. Those rows keep the session from being uploaded."""
    info = {"name": "gitleaks", "version": GITLEAKS, "ran": False}
    ok, why = gitleaks_ready()
    if not ok:
        return text, dict(info, why=why)
    before, left = len(red.map), []
    try:
        for _ in range(3):  # taking one value out can leave another showing; three rounds is plenty
            left = gitleaks_hits(text)
            todo = [h["value"] for h in left if h["replace"]]
            if not todo:
                break  # nothing found, or only what a person has to take out
            text = red.apply_secrets(text, todo, "gitleaks")
        else:
            left = gitleaks_hits(text)
    except RuntimeError as e:
        return text, dict(info, why=str(e), replaced=len(red.map) - before)
    return text, dict(info, ran=True, replaced=len(red.map) - before, left=sorted({h["line"] for h in left}),
                      rules=sorted({h["rule"] for h in left}))


def gitleaks_left(text: str) -> list[dict] | None:
    """What gitleaks still finds in a cleaned trace, as [{rule, value, line}], or None
    where gitleaks can't run. The site refuses an upload this isn't empty for."""
    if not gitleaks_bin():
        return None
    try:
        return gitleaks_hits(text)
    except RuntimeError:
        return None


# ---------------------------------------------------------------------------
# Importers: native session files -> STS (Hugging Face Session Trace Simple
# Format: a "session" header line, then {"type":"message","message":{...}}).
# Metadata such as cwd, git branch and original session ids is dropped.
# ---------------------------------------------------------------------------

# Pictures. Agents keep the pictures a session used inside their logs: a screenshot a
# tool took, one the person pasted. A trace keeps them too, each on the message it came
# with, as  "attachments": [{"type": "image/png", "data": "<base64>"}],  and the text
# says where each one stood: "[image 3]", numbered through the trace. Anything that
# reads only the text still reads a whole trace.
IMG = "\ue000"  # stands where a picture was, until finish() gives it its number
IMAGE_TYPES = {"image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp"}
MAX_IMAGES = 20  # pictures in one trace: what a person can look through, and what one check can read
MAX_IMAGE = 5 * 2 ** 20  # one picture, in bytes
MAX_TEXT = 10 * 2 ** 20  # everything in a trace that isn't a picture
MAX_UPLOAD = 25 * 2 ** 20  # a whole trace, pictures included. The site checks the same numbers.
DRAFT_DAYS = 7  # how long the site keeps a draft that nobody publishes
MARKER = re.compile(r"\[image (\d+)\]")
LEFT_OUT = re.compile(r"\[(?:image|file) left out: [^\]\n]*\]")


def image_kind(raw: bytes) -> str | None:
    """What a picture is, going by its first bytes and not by what it's called."""
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if raw[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if raw[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return None


# What a picture says beside what it shows: where and when it was taken, on what, by whom,
# and in some a smaller picture from before it was cropped. None of it is on the screen, so
# nobody looking a draft over would see it. A picture is copied part by part, and only the
# parts that change how it looks are kept, so its pixels stay as they were.
_PNG_KEEP = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"cICP", b"mDCV", b"cLLI",
             b"sBIT", b"bKGD", b"pHYs", b"caNv", b"acTL", b"fcTL", b"fdAT"}
_WEBP_KEEP = {b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP"}
_GIF_KEEP = (b"NETSCAPE2.0", b"ANIMEXTS1.0", b"ICCRGBG1012")  # how often it loops, and its colours
_JPEG_MARK = re.compile(rb"\xff[^\x00\xff\xd0-\xd7]", re.S)  # the next one after a scan's own bytes
_HAS_METADATA = re.compile(rb"!\xfe|Exif\0\0|eXIf|EXIF|http://ns\.adobe\.com|<x:xmpmeta|XMP Data|XML:com|tEXt|zTXt|iTXt|Photoshop 3\.0")


def _only_says_ai(raw: bytes) -> bool:
    """Whether a picture's signed origin (C2PA) says a model made it and nothing about a
    person: that label is worth keeping. One a camera or an editor wrote can hold a name, a
    place, or a smaller picture from before an edit."""
    return b"trainedAlgorithmicMedia" in raw and not re.search(rb"c2pa\.thumbnail|stds\.|cawg\.|CreativeWork", raw)


def _turned(exif: bytes) -> bytes | None:
    """An EXIF block that says only which way up the picture goes, or None if it needn't."""
    t = exif[6:] if exif[:6] == b"Exif\0\0" else exif
    e = {b"II": "<", b"MM": ">"}.get(t[:2])
    if not e or len(t) < 8:
        return None
    at = struct.unpack_from(e + "I", t, 4)[0]
    for i in range(struct.unpack_from(e + "H", t, at)[0]):
        tag, kind, _n, way = struct.unpack_from(e + "HHIH", t, at + 2 + 12 * i)
        if tag == 0x0112:
            return b"MM\0*" + struct.pack(">IHHHIHHI", 8, 1, 0x0112, 3, 1, way, 0, 0) if kind == 3 and 2 <= way <= 8 else None
    return None


def _bare_png(raw: bytes) -> bytes:
    out, at = [raw[:8]], 8
    keep = _PNG_KEEP | {b"caBX"} if _only_says_ai(raw) else _PNG_KEEP
    while True:
        n, kind = struct.unpack_from(">I4s", raw, at)
        if at + 12 + n > len(raw):
            raise ValueError("cut off")
        if kind in keep:
            out.append(raw[at:at + 12 + n])
        elif kind == b"eXIf" and (way := _turned(raw[at + 8:at + 8 + n])):
            out.append(struct.pack(">I", len(way)) + kind + way + struct.pack(">I", zlib.crc32(kind + way)))
        at += 12 + n
        if kind == b"IEND":  # anything after this isn't the picture
            return b"".join(out)


def _bare_jpeg(raw: bytes) -> bytes:
    out, at, turned, says_ai = [raw[:2]], 2, False, _only_says_ai(raw)
    while True:
        while raw[at + 1] == 0xff:
            at += 1
        if raw[at] != 0xff:
            raise ValueError("no marker")
        kind = raw[at + 1]
        if kind == 0xd9:  # a phone puts a second picture, or a video, after this
            return b"".join(out) + raw[at:at + 2]
        end = at + 2 + struct.unpack_from(">H", raw, at + 2)[0]
        body = raw[at + 4:end]
        if end > len(raw):
            raise ValueError("cut off")
        if kind == 0xda:  # a scan: its bytes run up to the next marker
            m = _JPEG_MARK.search(raw, end)
            if not m:
                return b"".join(out) + raw[at:]  # cut short, and shown as far as it goes
            end = m.end() - 2
            out.append(raw[at:end])
        elif kind == 0xe0 and body[:5] == b"JFIF\0":
            out.append(raw[at:end] if len(body) == 14 else b"\xff\xe0\0\x10" + body[:12] + b"\0\0")  # without its thumbnail
        elif kind == 0xe1 and body[:6] == b"Exif\0\0" and not turned and (way := _turned(body)):
            turned = True
            out.append(b"\xff\xe1" + struct.pack(">H", len(way) + 8) + b"Exif\0\0" + way)
        elif not (0xe0 <= kind <= 0xef or kind == 0xfe) or (kind == 0xe2 and body[:12] == b"ICC_PROFILE\0") \
                or (kind == 0xee and body[:5] == b"Adobe") or (kind == 0xeb and body[:2] == b"JP" and says_ai):
            out.append(raw[at:end])
        at = end


def _bare_gif(raw: bytes) -> bytes:
    def blocks(at):  # past a run of sub-blocks
        while raw[at]:
            at += raw[at] + 1
        return at + 1
    table = lambda flags: 3 << (flags & 7) + 1 if flags & 0x80 else 0  # noqa: E731
    at = 13 + table(raw[10])
    out = [raw[:at]]
    while raw[at] != 0x3b:
        if raw[at] == 0x2c:
            end = blocks(at + 11 + table(raw[at + 9]))
        elif raw[at] == 0x21:
            end = blocks(at + 2)
        else:
            raise ValueError("no block")
        if raw[at] == 0x2c or raw[at + 1] == 0xf9 or (raw[at + 1] == 0xff and raw[at + 3:at + 14] in _GIF_KEEP):
            out.append(raw[at:end])
        at = end
    return b"".join(out) + b";"


def _bare_webp(raw: bytes) -> bytes:
    size, at, parts, way = 8 + struct.unpack_from("<I", raw, 4)[0], 12, [], None
    if size > len(raw):
        raise ValueError("cut off")
    keep = _WEBP_KEEP | {b"C2PA"} if _only_says_ai(raw) else _WEBP_KEEP
    while at + 8 <= size:
        kind, n = struct.unpack_from("<4sI", raw, at)
        end = at + 8 + n + n % 2
        if at + 8 + n > size:
            raise ValueError("cut off")
        if kind in keep:
            parts.append(raw[at:end])
        elif kind == b"EXIF" and not way and (way := _turned(raw[at + 8:at + 8 + n])):
            parts.append(kind + struct.pack("<I", len(way)) + way)
        at = end
    if parts and parts[0][:4] == b"VP8X":  # its header says which of these it has
        flags = parts[0][8] & ~0x0c | (0x08 if way else 0)
        parts[0] = parts[0][:8] + bytes([flags]) + parts[0][9:]
    body = b"WEBP" + b"".join(parts)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def bare_picture(raw: bytes) -> bytes | None:
    """The picture without what it says beside what it shows (see above). One that can't be
    read part by part is returned as it is, or None if it looks like it has such notes."""
    try:
        return {"image/png": _bare_png, "image/jpeg": _bare_jpeg, "image/gif": _bare_gif, "image/webp": _bare_webp}[image_kind(raw)](raw)
    except (ValueError, IndexError, KeyError, struct.error):
        return None if _HAS_METADATA.search(raw) else raw


def _blob_of(b: dict) -> tuple[str, str, str] | None:
    """(type, base64, name) when a content block carries a file's bytes, in any of the
    shapes agents write. A picture given only by path, link or file id has no bytes here."""
    name = str(b.get("filename") or b.get("name") or b.get("title") or "")
    src = b.get("source")
    if isinstance(src, dict) and isinstance(src.get("data"), str) and src.get("type", "base64") == "base64":  # Anthropic
        return str(src.get("media_type") or ""), src["data"], name
    for k in ("image_url", "imageUrl", "url", "uri", "image"):  # OpenAI, Codex, Continue, OpenCode: a data: URL
        u = b.get(k)
        u = u.get("url") if isinstance(u, dict) and "url" in u else u
        if isinstance(u, str) and u.startswith("data:") and ";base64," in u[:120]:
            return u[5:u.index(";")], u[u.index(",") + 1:], name
        if isinstance(u, dict) and u.get("__type") == "Uint8Array" and isinstance(u.get("hex"), str):  # Cursor CLI
            try:
                return str(b.get("mimeType") or b.get("mediaType") or ""), base64.b64encode(bytes.fromhex(u["hex"])).decode(), name
            except ValueError:
                return None
    inline = b.get("inlineData") or b.get("inline_data")  # Gemini
    if isinstance(inline, dict) and isinstance(inline.get("data"), str):
        return str(inline.get("mimeType") or inline.get("mime_type") or ""), inline["data"], name
    kind = b.get("mimeType") or b.get("mime_type") or b.get("media_type") or b.get("mediaType") or b.get("mime")  # pi, Goose, Cline, MCP tools
    if isinstance(b.get("data"), str) and isinstance(kind, str) and "/" in kind:
        return kind, b["data"], name
    return None


def _text_of(content, att: list | None = None) -> str:
    """The text of a message's content. Given a list, att collects the pictures met on
    the way, and IMG marks where each stood."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for b in content:
            if isinstance(b, str):
                parts.append(b)
            elif isinstance(b, dict):
                t = str(b.get("type") or "")
                blob = _blob_of(b) if att is not None else None
                if blob:
                    att.append({"type": blob[0], "data": blob[1], "name": blob[2]})
                    parts.append(IMG)
                elif "image" in t:
                    parts.append("[image]")
                elif "text" in b and isinstance(b["text"], str):
                    parts.append(b["text"])
                elif "content" in b:
                    parts.append(_text_of(b["content"], att))
                elif "output" in b:
                    parts.append(_text_of(b["output"], att))
        return "\n".join(p for p in parts if p)
    if isinstance(content, dict):
        blob = _blob_of(content) if att is not None else None
        if blob:
            att.append({"type": blob[0], "data": blob[1], "name": blob[2]})
            return IMG
        return _text_of(content.get("text") or content.get("content") or content.get("output"), att)
    return str(content)


def finish(msgs: list[dict], images: bool = True) -> list[dict]:
    """The last step of reading any session: number its pictures through the trace, and
    leave out what a trace doesn't carry, saying so where each one stood. A picture is
    kept when it really is a PNG, JPEG, GIF or WebP, it's within MAX_IMAGE, it's among
    the first MAX_IMAGES, and the whole trace stays within MAX_UPLOAD. Reading a trace
    that was already through here changes nothing. What a picture says about where, when
    and on what it was made is taken out (see bare_picture)."""
    slots = []  # every picture in order: [its attachment, why it's left out]
    for m in msgs:
        for a in m.get("attachments") or []:
            slots.append([a, None] if isinstance(a, dict) else [{}, "unreadable"])
    if not slots and not any(IMG in (m.get("content") or "") for m in msgs):
        return msgs
    kept = 0
    for s in slots:
        a = s[0]
        kind, data = str(a.get("type") or ""), a.get("data")
        if a.get("left_out"):  # its owner took it out (see pictures_in)
            s[1] = str(a["left_out"])[:80]
            continue
        if not images:
            s[1] = "pictures are turned off"
            continue
        if kept >= MAX_IMAGES and (kind.startswith("image/") or "/" not in kind):
            s[1] = f"a trace carries {MAX_IMAGES}"
            continue
        try:
            raw = base64.b64decode("".join(data.split()), validate=True)
        except (AttributeError, ValueError):
            s[1] = "unreadable"
            continue
        real = image_kind(raw)
        if not real:
            s[1] = ("file", kind if "/" in kind and not kind.startswith("image/") else "not a PNG, JPEG, GIF or WebP")
        elif len(raw) > MAX_IMAGE:
            s[1] = f"over {MAX_IMAGE // 2 ** 20} MB"
        elif kept >= MAX_IMAGES:
            s[1] = f"a trace carries {MAX_IMAGES}"
        elif not (raw := bare_picture(raw)):
            s[1] = "its hidden details couldn't be taken out"
        else:
            kept += 1
            s[0] = {"type": real, "data": base64.b64encode(raw).decode()}
    # The whole trace has a size too. The last pictures go first.
    text = sum(len((m.get("content") or "").encode()) + len(json.dumps(m.get("toolCalls") or "")) + len(m.get("reasoningContent") or "")
               for m in msgs)
    room = MAX_UPLOAD - text - 200 * len(msgs)
    for s in slots:
        if s[1] is None:
            room -= len(s[0]["data"]) + 60
            if room < 0:
                s[1] = f"the trace would be over {MAX_UPLOAD // 2 ** 20} MB"
    n, i = 0, 0
    for m in msgs:
        mine = slots[i:i + len(m.get("attachments") or [])]
        i += len(mine)
        marks, keep = [], []
        for a, why in mine:
            if why is None:
                n += 1
                marks.append(f"[image {n}]")
                keep.append(a)
            elif isinstance(why, tuple):
                marks.append(f"[file left out: {why[1]}]")
            else:
                marks.append(f"[image left out: {why}]")
        bits = (m.get("content") or "").split(IMG)
        out = bits[0]
        for j, bit in enumerate(bits[1:]):
            out += (marks[j] if j < len(marks) else "") + bit
        if len(marks) > len(bits) - 1:  # its place in the text was lost: say it at the end
            out = "\n".join(x for x in [out] + marks[len(bits) - 1:] if x)
        m["content"] = out
        if keep:
            m["attachments"] = keep
        else:
            m.pop("attachments", None)
    return msgs


def attachments(msgs: list[dict]) -> list[dict]:
    """Every picture in a trace, in the order its numbers go."""
    return [a for m in msgs for a in m.get("attachments") or []]


def drop_pictures(text: str, numbers: set | None = None, why: str = "taken out before publishing") -> tuple[str, list[dict]]:
    """A trace with some of its pictures left out: numbers as in "[image 2]", or None for
    all of them. Each leaves a note where it stood and the rest are numbered again.
    Returns (the trace, its messages)."""
    head = (_lines(text, lenient=True) or [{}])[0]
    harness, model, msgs = _detect(text)
    for n, a in enumerate(attachments(msgs), 1):
        if isinstance(a, dict) and (numbers is None or n in numbers):
            a.pop("data", None)
            a["left_out"] = why
    msgs = finish(msgs)
    return to_sts(harness, model, msgs, str(head.get("name") or "") if isinstance(head, dict) else ""), msgs


def without_pictures(msgs: list[dict]) -> list[dict]:
    """The same messages with the pictures' bytes taken off, for anything that reads text."""
    return [{k: v for k, v in m.items() if k != "attachments"} for m in msgs]


KEEP_IMAGES = True  # --no-images turns this off for one run


def pictures_aside(text: str) -> tuple[str, dict]:
    """(a trace with its pictures' bytes taken off, the bytes). Megabytes of base64 would
    slow a search down, and a name can turn up in them by chance, so anything that
    searches or edits a trace's text does it on the first and gives pictures_back the second."""
    lines, held = text.split("\n"), {}
    for i, ln in enumerate(lines):
        if '"attachments"' not in ln:
            continue
        try:
            row = json.loads(ln)
        except ValueError:
            continue
        m = row.get("message") if isinstance(row, dict) else None
        if isinstance(m, dict) and isinstance(m.get("attachments"), list):
            held[i] = m["attachments"]
            m["attachments"] = [{k: v for k, v in a.items() if k != "data"} if isinstance(a, dict) else a for a in held[i]]
            lines[i] = json.dumps(row, ensure_ascii=False)
    return "\n".join(lines), held


def pictures_back(text: str, held: dict) -> str:
    lines = text.split("\n")
    for i, att in held.items():
        row = json.loads(lines[i])
        row["message"]["attachments"] = att
        lines[i] = json.dumps(row, ensure_ascii=False)
    return "\n".join(lines)


def picture_folder(cleaned: str) -> str:
    return re.sub(r"\.cleaned\.jsonl$", "", cleaned) + ".images"


_PICTURE_FILE = re.compile(r"\d+\.(?:png|jpg|gif|webp)")


def pictures_out(text: str, cleaned: str) -> tuple[str, str | None]:
    """Take a cleaned trace's pictures out into files beside it, 1.png, 2.jpg and so on,
    by their numbers. The cleaned file stays text a person or an agent can read, and
    the pictures can be looked at. Deleting one of the files leaves that picture out
    of the upload. Returns (the text that goes in the file, the folder or None)."""
    folder = picture_folder(cleaned)
    if os.path.isdir(folder):
        for f in os.listdir(folder):
            if _PICTURE_FILE.fullmatch(f):
                os.unlink(os.path.join(folder, f))
    bare, held = pictures_aside(text)
    if not held:
        if os.path.isdir(folder) and not os.listdir(folder):
            os.rmdir(folder)
        return text, None
    os.makedirs(folder, mode=0o700, exist_ok=True)
    lines, n = bare.split("\n"), 0
    for i in sorted(held):
        row, refs = json.loads(lines[i]), []
        for a in held[i]:
            n += 1
            name = f"{n}.{IMAGE_TYPES[a['type']]}"
            fd = os.open(os.path.join(folder, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(base64.b64decode(a["data"]))
            refs.append({"type": a["type"], "file": name})
        row["message"]["attachments"] = refs
        lines[i] = json.dumps(row, ensure_ascii=False)
    return "\n".join(lines), folder


def pictures_in(text: str, cleaned: str) -> str:
    """The reverse, for upload: put the pictures' bytes back from their files. A picture
    whose file is gone is left out, and the rest are numbered again."""
    folder, lines, any_ = picture_folder(cleaned), text.split("\n"), False
    for i, ln in enumerate(lines):
        if '"file"' not in ln or '"attachments"' not in ln:
            continue
        try:
            row = json.loads(ln)
        except ValueError:
            continue
        m = row.get("message") if isinstance(row, dict) else None
        if not isinstance(m, dict) or not isinstance(m.get("attachments"), list):
            continue
        att = []
        for a in m["attachments"]:
            name = a.get("file") if isinstance(a, dict) else None
            if not isinstance(name, str) or "data" in a:
                att.append(a)
                continue
            try:  # only a file this program would have written there, whatever the cleaned file says
                if not _PICTURE_FILE.fullmatch(name):
                    raise OSError(name)
                with open(os.path.join(folder, name), "rb") as f:
                    att.append({"type": a.get("type"), "data": base64.b64encode(f.read()).decode()})
            except OSError:
                att.append({"type": a.get("type"), "left_out": "taken out before upload"})
        m["attachments"], lines[i], any_ = att, "", True
        lines[i] = json.dumps(row, ensure_ascii=False)
    if not any_:
        return text
    rows = _lines("\n".join(lines))
    head = next((r for r in rows or [] if isinstance(r, dict) and r.get("type") == "session"), None)
    if not rows or not head:
        return text
    msgs = finish(from_pi_or_sts(rows)[0])
    return "\n".join([json.dumps(head, ensure_ascii=False)]
                     + [json.dumps({"type": "message", "message": m}, ensure_ascii=False) for m in msgs]) + "\n"


# Blocks harnesses inject into user turns: instructions files, memory, environment
# details. They are long, mostly about the uploader's machine, and not part of the task.
# Codex puts a line above its block that names the project's folder.
_AGENTS_HEAD = re.compile(r"(?<!#)#+ AGENTS\.md instructions(?: for [^\n]{0,1000})?(?:(?<![ \t])[ \t]+)?(?:\n\s*|$)")
BOILERPLATE = re.compile(r"<(system-reminder|environment_context|environment_details|user_instructions|INSTRUCTIONS|permissions instructions)>")
_SPACE = re.compile(r"\s*")


def _clean(text: str) -> str:
    """Take those blocks out, each with the space after it and the AGENTS.md heading Codex puts
    above one. The text is read once, whatever the tags in it: one pattern for a whole block went
    back over the rest of the message for every tag that was opened and never closed, and the
    site runs this on each upload."""
    if "<" not in text:
        return "" if text[:1] == "#" and _AGENTS_HEAD.fullmatch(text.strip()) else text  # a trace cleaned before kept that line
    out, pos, unclosed = [], 0, set()
    m = BOILERPLATE.search(text)
    while m:
        tag = m.group(1)
        end = -1 if tag in unclosed else text.find(f"</{tag}>", m.end())
        if end < 0:
            unclosed.add(tag)  # nothing closes it from here on, so nothing closes a later one either
            m = BOILERPLATE.search(text, m.end())
            continue
        upto = text[pos:m.start()]
        head = None
        for h in _AGENTS_HEAD.finditer(upto):
            head = h
        out.append(upto[:head.start()] if head and head.end() == len(upto) else upto)
        pos = _SPACE.match(text, end + len(tag) + 3).end()
        m = BOILERPLATE.search(text, pos)
    out.append(text[pos:])
    return "".join(out).strip()


_REMINDERS_FIRST = re.compile(r"(?:\s*<system-reminder>.*?</system-reminder>)+\s*", re.S)


def _no_reminders(text: str) -> str:
    """A tool's result without the reminders the harness put before or after it: memory files,
    notes for the model. One in the middle stays, since it may be in the file the tool read.
    The text is read once, however many there are, as in _clean."""
    a, b = "<system-reminder>", "</system-reminder>"
    if a not in text:
        return text
    m = _REMINDERS_FIRST.match(text)
    start, end = m.end() if m else 0, len(text)
    while True:
        stop = end
        while stop > start and text[stop - 1].isspace():
            stop -= 1
        at = text.rfind(a, start, stop) if text.endswith(b, start, stop) else -1
        if at < 0:
            return text[start:stop].lstrip() if m or end < len(text) else text
        end = at


def _args(a) -> str:
    return a if isinstance(a, str) else json.dumps(a, ensure_ascii=False)


def _msg(role, content="", **kw):
    m = {"role": role, "content": _clean(content) if role in ("user", "system") else _no_reminders(content) if role == "tool" else content}
    m.update({k: v for k, v in kw.items() if v not in (None, "", [])})
    return m


def _lines(raw: str, lenient: bool = False):
    """JSONL rows, or None if a line isn't JSON. Lines end at "\n" only:
    str.splitlines also breaks at U+2028 and friends, which JSON allows inside
    a string. lenient drops a last line that was cut off mid-write."""
    lines = [ln for ln in raw.split("\n") if ln.strip()]
    out = []
    for i, ln in enumerate(lines):
        try:
            out.append(json.loads(ln))
        except json.JSONDecodeError:
            if lenient and out and i == len(lines) - 1:
                break
            return None
    return out


def _add_anthropic(msgs, role, content, model=None, merge=False):
    """Append one Anthropic-style message (string or content blocks). Used for
    Claude Code and for Cline / Roo / Kilo, which store Anthropic messages."""
    blocks = content if isinstance(content, list) else [{"type": "text", "text": content or ""}]
    if role == "assistant":
        text, think, calls = [], [], []
        for b in blocks:
            bt = b.get("type") if isinstance(b, dict) else None
            if bt == "text":
                text.append(b.get("text", ""))
            elif bt in ("thinking", "redacted_thinking"):
                think.append(b.get("thinking", "") or "[redacted thinking]")
            elif bt == "tool_use":
                calls.append({"id": b.get("id"), "function": {"name": b.get("name"), "arguments": _args(b.get("input", {}))}})
        if merge and msgs and msgs[-1]["role"] == "assistant":
            prev = msgs[-1]  # Claude Code writes one line per content block
            if text:
                prev["content"] = "\n".join(x for x in [prev["content"], *text] if x)
            if think:
                prev["reasoningContent"] = "\n".join(x for x in [prev.get("reasoningContent", ""), *think] if x)
            if calls:
                prev.setdefault("toolCalls", []).extend(calls)
        else:
            msgs.append(_msg("assistant", "\n".join(text), reasoningContent="\n".join(think), toolCalls=calls, model=model))
        return
    plain = []
    for b in blocks:
        if isinstance(b, dict) and b.get("type") == "tool_result":
            att = []
            msgs.append(_msg("tool", _text_of(b.get("content"), att), toolCallId=b.get("tool_use_id"), attachments=att))
        else:
            plain.append(b)
    if plain:
        att = []
        m = _msg("user", _text_of(plain, att), attachments=att)
        if m["content"]:
            msgs.append(m)


def from_claude_code(rows):
    msgs, model, last_id = [], None, None
    for r in rows:
        t, m = r.get("type"), r.get("message") or {}
        if t == "user" and r.get("isMeta") and msgs and isinstance(m.get("content"), list):
            # The harness's own rows are left out, except what it shows the model there: the
            # pages of a PDF a tool read arrive as pictures in the row after the tool's result.
            att = []
            marks = _text_of([b for b in m["content"] if isinstance(b, dict) and _blob_of(b)], att)
            if att:
                msgs[-1]["content"] = "\n".join(x for x in [msgs[-1].get("content") or "", marks] if x)
                msgs[-1]["attachments"] = (msgs[-1].get("attachments") or []) + att
        if t not in ("user", "assistant") or r.get("isMeta"):
            continue
        if t == "assistant":
            model = m.get("model") or model
            mid = m.get("id")
            _add_anthropic(msgs, "assistant", m.get("content"), m.get("model"), merge=bool(mid and mid == last_id))
            last_id = mid
        else:
            last_id = None
            _add_anthropic(msgs, "user", m.get("content"))
    return msgs, model


def from_anthropic_messages(items):
    msgs = []
    for m in items:
        _add_anthropic(msgs, "assistant" if m.get("role") == "assistant" else "user", m.get("content"), m.get("model"))
    return msgs, None


def _gemini_parts(msgs, role, parts, model=None):
    """Gemini API Content parts (Qwen Code records)."""
    text, think, calls, att = [], [], [], []
    for p in parts or []:
        if not isinstance(p, dict):
            continue
        if "functionCall" in p:
            fc = p["functionCall"] or {}
            calls.append({"id": fc.get("id"), "function": {"name": fc.get("name"), "arguments": _args(fc.get("args", {}))}})
        elif "functionResponse" in p:
            fr = p["functionResponse"] or {}
            resp = fr.get("response")
            out = resp.get("output", resp) if isinstance(resp, dict) else resp
            seen = []  # what the tool showed: pictures ride inside the response
            marks = _text_of(fr.get("parts"), seen)
            msgs.append(_msg("tool", "\n".join(x for x in [out if isinstance(out, str) else _args(out), marks] if x),
                             toolCallId=fr.get("id"), attachments=seen))
        elif p.get("thought"):
            think.append(p.get("text", ""))
        elif "text" in p:
            text.append(p["text"])
        elif _blob_of(p):
            text.append(_text_of(p, att))
    if role in ("model", "assistant"):
        if text or think or calls:
            msgs.append(_msg("assistant", "\n".join(text), reasoningContent="\n".join(think), toolCalls=calls, model=model,
                             attachments=att))
    elif text:
        m = _msg("user", "\n".join(text), attachments=att)
        if m["content"]:
            msgs.append(m)


def from_qwen(rows):
    msgs, model = [], None
    for r in rows:
        m = r.get("message")
        if r.get("type") not in ("user", "assistant", "tool_result") or not isinstance(m, dict) or r.get("isSidechain"):
            continue
        if r.get("type") == "user" and r.get("subtype") not in (None, "mid_turn_user_message", "realtime_message"):
            continue
        model = r.get("model") or model
        _gemini_parts(msgs, m.get("role", r["type"]), m.get("parts"), r.get("model"))
    return msgs, model


def from_copilot(rows):
    msgs, model = [], None
    assets = {(r.get("data") or {}).get("assetId"): r["data"] for r in rows
              if r.get("type") == "session.binary_asset" and isinstance(r.get("data"), dict)}

    def held(items, att):  # the pictures among a message's attachments or a tool's results
        marks, had = [], {a["data"] for a in att}
        for x in items or []:
            if not isinstance(x, dict):
                continue
            x = {**x, **{k: v for k, v in (assets.get(x.get("assetId")) or {}).items() if k in ("data", "mimeType")}}
            blob = _blob_of(x)
            if blob and blob[1] not in had:
                had.add(blob[1])
                att.append({"type": blob[0], "data": blob[1], "name": blob[2]})
                marks.append(IMG)
        return "\n".join(marks)
    for r in rows:
        t, d = r.get("type"), r.get("data") or {}
        if t == "user.message":
            att = []
            marks = held(d.get("attachments"), att)
            m = _msg("user", "\n".join(x for x in [_text_of(d.get("content")), marks] if x), attachments=att)
            if m["content"]:
                msgs.append(m)
        elif t == "assistant.message":
            model = d.get("model") or model
            calls = [{"id": c.get("toolCallId"), "function": {"name": c.get("name"), "arguments": _args(c.get("arguments", {}))}}
                     for c in d.get("toolRequests") or []]
            msgs.append(_msg("assistant", _text_of(d.get("content")), reasoningContent=d.get("reasoningText"),
                             toolCalls=calls, model=d.get("model")))
        elif t == "tool.execution_complete":
            res = d.get("result") or {}
            att = []
            out = _text_of(res.get("content") or res.get("detailedContent")) if isinstance(res, dict) else _text_of(res)
            if isinstance(res, dict):
                marks = held((res.get("contents") or []) + (res.get("binaryResultsForLlm") or []), att)
                out = "\n".join(x for x in [out, marks] if x)
            if not out and d.get("error"):
                out = "error: " + _text_of((d.get("error") or {}).get("message"))
            msgs.append(_msg("tool", out, toolCallId=d.get("toolCallId"), attachments=att))
    return msgs, model


def from_continue(obj):
    msgs, model, think = [], obj.get("chatModelTitle"), ""
    for item in obj.get("history", []):
        m = (item or {}).get("message") or {}
        role = m.get("role")
        if role == "thinking":
            think += _text_of(m.get("content"))
            continue
        if role == "tool":
            msgs.append(_msg("tool", _text_of(m.get("content")), toolCallId=m.get("toolCallId")))
        elif role in ("user", "assistant"):
            calls = [{"id": c.get("id"), "function": {"name": (c.get("function") or {}).get("name"),
                                                      "arguments": _args((c.get("function") or {}).get("arguments", ""))}}
                     for c in m.get("toolCalls") or []]
            att = []
            msg = _msg(role, _text_of(m.get("content"), att), reasoningContent=think if role == "assistant" else "",
                       toolCalls=calls, attachments=att)
            if msg["content"] or calls or role == "assistant":
                msgs.append(msg)
            think = ""
    return msgs, model


def gemini_jsonl(rows):
    """Newer Gemini CLI writes a JSONL event log: metadata, message records,
    and $set / $patch updates. Rebuild the final message list."""
    order, by_id = [], {}
    for r in rows:
        if r.get("type") in ("user", "gemini", "info", "error", "warning") and "id" in r:
            if r["id"] not in by_id:
                order.append(r["id"])
            by_id[r["id"]] = dict(r)
        patch = r.get("$patch")
        if isinstance(patch, dict):
            for u in patch.get("updates") or [patch]:
                if isinstance(u, dict) and u.get("id") in by_id:
                    by_id[u["id"]].update({k: v for k, v in u.items() if k in ("content", "toolCalls")})
            for rid in patch.get("removeIds") or []:
                by_id.pop(rid, None)
    return {"messages": [by_id[i] for i in order if i in by_id]}


def from_codex(rows):
    msgs, model = [], None
    for r in rows:
        if r.get("type") == "turn_context":
            model = (r.get("payload") or {}).get("model") or model
            continue
        p = r.get("payload") if "payload" in r else r
        if r.get("type") in ("event_msg", "session_meta", "compacted") or not isinstance(p, dict):
            continue
        t = p.get("type")
        # With rollout_image_blobs on, Codex keeps pictures in a database of its own and leaves
        # a stand-in picture here, with a line-level "images" list. A stand-in isn't uploaded.
        aside = isinstance(r.get("images"), list) and bool(r["images"])
        if t == "message":
            role = p.get("role", "user")
            if role in ("developer", "system"):
                continue  # harness system prompt, not part of the task
            att = None if aside else []
            m = _msg(role, _text_of(p.get("content"), att), attachments=att)
            if m["content"]:
                msgs.append(m)
        elif t == "reasoning":
            txt = _text_of(p.get("summary")) or _text_of(p.get("content"))
            if msgs and msgs[-1]["role"] == "assistant" and not msgs[-1]["content"]:
                msgs[-1]["reasoningContent"] = txt
            else:
                msgs.append(_msg("assistant", "", reasoningContent=txt or "[reasoning]"))
        elif t in ("function_call", "custom_tool_call", "local_shell_call"):
            args = p.get("arguments") if t == "function_call" else p.get("input") or p.get("action")
            call = {"id": p.get("call_id") or p.get("id"), "function": {"name": p.get("name") or "shell", "arguments": _args(args)}}
            if msgs and msgs[-1]["role"] == "assistant":
                msgs[-1].setdefault("toolCalls", []).append(call)
            else:
                msgs.append(_msg("assistant", "", toolCalls=[call]))
        elif t in ("function_call_output", "custom_tool_call_output", "local_shell_call_output"):
            out = p.get("output")
            if isinstance(out, dict):
                out = out.get("content_items") or out.get("content") or out.get("output")
            att = None if aside else []
            msgs.append(_msg("tool", _text_of(out, att), toolCallId=p.get("call_id"), attachments=att))
        elif t == "image_generation_call" and isinstance(p.get("result"), str) and p["result"]:
            msgs.append(_msg("assistant", IMG, attachments=[{"type": "image/png", "data": p["result"], "name": ""}]))
    return msgs, model


def from_gemini(obj):
    msgs, model = [], None
    for m in obj.get("messages", []):
        t = m.get("type")
        model = m.get("model") or model
        if t == "user":
            att = []
            msgs.append(_msg("user", _text_of(m.get("content"), att), attachments=att))
        elif t in ("gemini", "model", "assistant"):
            think = "\n".join(f"{x.get('subject', '')}: {x.get('description', '')}" for x in m.get("thoughts") or [])
            calls, results = [], []
            for c in m.get("toolCalls") or []:
                calls.append({"id": c.get("id"), "function": {"name": c.get("name"), "arguments": _args(c.get("args", {}))}})
                res, att = c.get("result"), []
                if isinstance(res, list):  # a picture is inside the function's response, or the part after it
                    bits = []
                    for x in res:
                        if not isinstance(x, dict):
                            continue
                        fr = x.get("functionResponse")
                        if isinstance(fr, dict):
                            bits += [_text_of((fr.get("response") or {}).get("output")), _text_of(fr.get("parts"), att)]
                        else:
                            bits.append(_text_of(x, att))
                    res = "\n".join(b for b in bits if b)
                results.append(_msg("tool", _text_of(res, att) if not isinstance(res, str) else res, toolCallId=c.get("id"),
                                    attachments=att))
            att = []
            msgs.append(_msg("assistant", _text_of(m.get("content"), att), reasoningContent=think, toolCalls=calls,
                             model=m.get("model"), attachments=att))
            msgs.extend(results)
    return msgs, model


def from_pi_or_sts(rows):
    msgs, model, harness = [], None, None
    seen = 0  # pictures so far: the next one's marker says seen + 1
    for r in rows:
        if r.get("type") == "session":
            harness = r.get("harness")
            model = r.get("model") or model
            continue
        m = r.get("message") if r.get("type") == "message" else None
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        model = m.get("model") or model
        # A trace in the shared format has its pictures beside the text, already numbered.
        att = [a for a in m.get("attachments") or [] if isinstance(a, dict)] if isinstance(m.get("attachments"), list) else []
        content = m.get("content")
        if att and isinstance(content, str):
            for j in range(len(att)):
                content = content.replace(f"[image {seen + j + 1}]", IMG, 1)
        seen += len(att)
        if role in ("toolResult", "tool"):
            msgs.append(_msg("tool", _text_of(content, att), toolCallId=m.get("toolCallId"), attachments=att))
            continue
        text, think, calls = [], [m.get("reasoningContent") or ""], list(m.get("toolCalls") or [])
        if isinstance(content, list):
            for b in content:
                bt = b.get("type") if isinstance(b, dict) else None
                if bt == "toolCall":
                    calls.append({"id": b.get("id"), "function": {"name": b.get("name"), "arguments": _args(b.get("arguments", {}))}})
                elif bt == "thinking":
                    think.append(b.get("thinking", ""))
                else:
                    text.append(_text_of([b], att))
        else:
            text.append(_text_of(content, att))
        out = _msg(role if role in ("user", "assistant", "system") else "user", "\n".join(x for x in text if x),
                   reasoningContent="\n".join(x for x in think if x), toolCalls=calls, model=m.get("model"),
                   attachments=att)
        if out["content"] or role != "user" or att or not any(text):  # not one that was only a harness's own text
            msgs.append(out)
    return msgs, model, harness


def from_openai_messages(items):
    msgs, model = [], None
    for m in items:
        role = m.get("role")
        if role == "function":
            role = "tool"
        calls = [{"id": c.get("id"), "function": {"name": (c.get("function") or {}).get("name"), "arguments": _args((c.get("function") or {}).get("arguments", ""))}}
                 for c in m.get("tool_calls") or []]
        att = []
        msgs.append(_msg(role if role in ("user", "assistant", "system", "tool") else "user", _text_of(m.get("content"), att),
                         reasoningContent=m.get("reasoning_content") or m.get("reasoning"), toolCalls=calls,
                         toolCallId=m.get("tool_call_id"), attachments=att))
    return msgs, model


def _swap(t):
    return (t[1], t[0])


def detect_and_convert(raw: str, images: bool = True):
    """Return (harness, model, messages). Raises ValueError if unrecognised.
    images=False leaves every picture out."""
    harness, model, msgs = _detect(raw)
    return harness, model, finish(msgs, images)


def _detect(raw: str):
    rows = _lines(raw, lenient=True)  # a session that's still running can end mid-line
    if rows and all(isinstance(r, dict) for r in rows):
        types = {r.get("type") for r in rows}
        if types & {"session_meta", "response_item", "turn_context"}:
            return ("codex",) + _swap(from_codex(rows))
        if types & {"user.message", "assistant.message", "session.start"}:
            return ("copilot-cli",) + _swap(from_copilot(rows))
        if any(isinstance(r.get("message"), dict) and "parts" in r["message"] for r in rows):
            return ("qwen-code",) + _swap(from_qwen(rows))
        if "gemini" in types or any("projectHash" in r for r in rows[:1]):
            return ("gemini-cli",) + _swap(from_gemini(gemini_jsonl(rows)))
        if any(isinstance(r.get("message"), dict) and r.get("type") in ("user", "assistant") for r in rows) \
                and any("sessionId" in r or "uuid" in r for r in rows):
            return ("claude-code",) + _swap(from_claude_code(rows))
        if "message" in types and any(r.get("type") == "session" for r in rows):
            msgs, model, harness = from_pi_or_sts(rows)
            return (harness or "pi", model, msgs)
        if all("role" in r for r in rows):
            return ("openai-messages",) + _swap(from_openai_messages(rows))
        if any(r.get("type") == "message" and isinstance(r.get("payload"), dict) for r in rows) or \
                any(r.get("type") in ("function_call", "reasoning") for r in rows):
            return ("codex",) + _swap(from_codex(rows))
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        raise ValueError("not JSON or JSONL")
    if isinstance(obj, dict) and isinstance(obj.get("history"), list):
        return ("continue",) + _swap(from_continue(obj))
    if isinstance(obj, dict) and isinstance(obj.get("messages"), list):
        if any(m.get("type") in ("gemini", "model") for m in obj["messages"] if isinstance(m, dict)):
            return ("gemini-cli",) + _swap(from_gemini(obj))
        return ("openai-messages",) + _swap(from_openai_messages(obj["messages"]))
    if isinstance(obj, list) and obj and all(isinstance(m, dict) and "role" in m for m in obj):
        anthropic = any(isinstance(m.get("content"), list) and any(isinstance(b, dict) and b.get("type") in ("tool_use", "tool_result")
                                                                    for b in m["content"]) for m in obj)
        if anthropic:
            return ("cline",) + _swap(from_anthropic_messages(obj))
        return ("openai-messages",) + _swap(from_openai_messages(obj))
    raise ValueError("unrecognised trace format")


def to_sts(harness: str, model: str | None, msgs: list[dict], name: str = "") -> str:
    head = {"type": "session", "harness": harness, "id": _secrets.token_hex(8)}
    if name:
        head["name"] = name
    if model:
        head["model"] = model
    lines = [json.dumps(head, ensure_ascii=False)]
    lines += [json.dumps({"type": "message", "message": m}, ensure_ascii=False) for m in msgs]
    return "\n".join(lines) + "\n"


def asked(msgs: list, limit: int = 40, width: int = 300) -> list:
    """What the person asked for in a session, in order, as [step, words]: each of their
    messages on one line and cut to width. A draft's owner sees these beside it, to
    remember what the session was. step counts messages from 1, as the trace's page does."""
    out = []
    for n, m in enumerate(msgs, 1):
        said = m.get("content") if isinstance(m, dict) and m.get("role") == "user" else None
        said = re.sub(r"\s+", " ", said).strip() if isinstance(said, str) else ""
        if not said:
            continue
        if len(said) > width:  # cut at a word, not through one
            said = said[:width].rsplit(" ", 1)[0].rstrip(" ,;:.-") + " …"
        out.append([n, said])
        if len(out) == limit:
            break
    return out


def msgs_sha(msgs: list[dict]) -> str:
    """What makes two uploads the same trace: its messages, whatever the title says.
    The site refuses a second copy, and the cli asks with this before it sends one."""
    return hashlib.sha256(json.dumps(msgs, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def not_a_session(text: str) -> str | None:
    """Why a big upload doesn't read like an agent session, or None when it does.

    The site is public and free, so it mustn't double as file storage. A file encoded
    into a trace shows up as long runs with no spaces, or as text that barely
    compresses. Of 160 real sessions measured, none over 200 KB had more than 18% of
    its text in such runs, and none compressed to more than 34% of its size; the limits
    here are 50% and 45%. Small uploads aren't worth testing."""
    if len(text) < 200_000:
        return None
    packed = sum(len(m) for m in re.findall(r"\S{200,}", text))
    if packed > len(text) / 2:
        return "more than half of it is long unbroken strings, like encoded files"
    sample = text[:2_000_000].encode("utf-8", "replace")
    if len(zlib.compress(sample, 6)) > 0.45 * len(sample):
        return "it reads like packed or random data, not like text"
    return None


def session_text(msgs: list[dict]) -> str:
    """Everything said and done in a session as plain text, for not_a_session."""
    return "\n".join(_strings(msgs))


def how_big(n: int) -> str:
    """A count for a sentence: 950, 45k, 1.2M."""
    if n < 1000:
        return str(round(n, -1) if n >= 100 else n)
    if n < 1_000_000:
        return f"{round(n / 1000)}k"
    return f"{n / 1e6:.1f}M"


def thanks(results: list[dict]) -> str:
    """The line after an upload: how much was shared. Tokens are an estimate, a quarter
    of the bytes, which is close for English and code."""
    done = [r for r in results if r.get("uploaded")]
    if not done:
        return ""
    turns, tokens = sum(r.get("turns") or 0 for r in done), sum(r.get("tokens") or 0 for r in done)
    what = "a trace" if len(done) == 1 else f"{len(done)} traces"
    return (f"Thank you for sharing {what} spanning {turns:,} turn{'' if turns == 1 else 's'} "
            f"and about {how_big(tokens)} tokens!")


# ---------------------------------------------------------------------------
# Harnesses that keep sessions in SQLite: Cursor, OpenCode and Goose.
# One database holds many sessions, so a session is named "<database>#<id>".
# The database is opened read-only and never changed.
# ---------------------------------------------------------------------------
def _open_db(path: str):
    uri = pathlib.Path(os.path.abspath(path)).as_uri()
    try:
        db = sqlite3.connect(uri + "?mode=ro", uri=True, timeout=5)
        db.execute("select count(*) from sqlite_master").fetchone()
        return db
    except sqlite3.Error:  # no write access next to it for the -shm file: read it as a snapshot
        return sqlite3.connect(uri + "?immutable=1", uri=True)


def _tables(db) -> set:
    return {r[0] for r in db.execute("select name from sqlite_master where type='table'")}


def _j(v):
    if v is None:
        return None
    if isinstance(v, (bytes, bytearray, memoryview)):
        v = bytes(v).decode("utf-8", "replace")
    try:
        return json.loads(v)
    except (TypeError, ValueError):
        return None


def _ms(v) -> float:
    """Unix seconds from a millisecond number or an ISO / SQLite timestamp."""
    if isinstance(v, (int, float)):
        return v / 1000 if v > 1e11 else float(v)
    if isinstance(v, str) and v:
        import datetime as _dt
        try:
            t = _dt.datetime.fromisoformat(v.replace("Z", "+00:00").replace(" ", "T", 1))
            if t.tzinfo is None:
                t = t.replace(tzinfo=_dt.timezone.utc)
            return t.timestamp()
        except ValueError:
            return 0.0
    return 0.0


# OpenCode -------------------------------------------------------------------
# 1.x keeps `session`, `message` and `part`; 2.x keeps `session_v2` and
# `session_message` (assistant content inline, or in `session_part`).
def opencode_sessions(path: str, include_sub: bool = False):
    db = _open_db(path)
    t, out, seen = _tables(db), [], set()
    if {"session_v2", "session_message"} <= t:
        size = dict(db.execute("select session_id, sum(length(data)) from session_message group by session_id"))
        if "session_part" in t:
            for sid, n in db.execute("select session_id, sum(length(data)) from session_part group by session_id"):
                size[sid] = size.get(sid, 0) + (n or 0)
        for sid, title, upd, parent in db.execute("select id, title, time_updated, parent_id from session_v2"):
            seen.add(sid)
            if (parent and not include_sub) or not size.get(sid):
                continue
            out.append((_ms(upd), sid, title or "", size[sid]))
    if {"session", "message", "part"} <= t:
        size = dict(db.execute("select session_id, sum(length(data)) from part group by session_id"))
        for sid, title, upd, parent in db.execute("select id, title, time_updated, parent_id from session"):
            if sid in seen or (parent and not include_sub) or not size.get(sid):
                continue
            out.append((_ms(upd), sid, title or "", size[sid]))
    db.close()
    return out


def _oc_content(c, att: list | None = None) -> str:
    """A file part with its bytes in it (a data: URL) is kept; one that only names a file is named."""
    if isinstance(c, list):
        c = [{"type": "text", "text": f"[file: {b.get('name') or b.get('filename') or b.get('mime') or ''}]"}
             if isinstance(b, dict) and b.get("type") == "file" and not (att is not None and _blob_of(b)) else b for b in c]
    return _text_of(c, att)


def _oc_tool_output(state: dict, att: list | None = None) -> str:
    st = state.get("status")
    if st == "completed":
        out = _text_of(state.get("output")) if "output" in state else _oc_content(state.get("content"), att)
        more = _oc_content(state.get("attachments"), att) if isinstance(state.get("attachments"), list) else ""
        return "\n".join(x for x in [out, more] if x)
    if st == "error":
        err = state.get("error")
        return "Error: " + (err.get("message", "") if isinstance(err, dict) else str(err or ""))
    return "[" + (st or "no result") + "]"


def from_opencode_v1(db, sid):
    parts = {}
    for mid, data in db.execute("select message_id, data from part where session_id=? order by message_id, id", (sid,)):
        p = _j(data)
        if isinstance(p, dict):
            parts.setdefault(mid, []).append(p)
    msgs, model = [], None
    for mid, data in db.execute("select id, data from message where session_id=? order by time_created, id", (sid,)):
        info = _j(data) or {}
        ps = parts.get(mid, [])
        if info.get("role") == "user":
            text, att = [], []
            for p in ps:
                pt = p.get("type")
                if pt == "text" and not p.get("ignored"):
                    text.append(p.get("text", ""))
                elif pt == "file":
                    text.append(_oc_content([p], att))
                elif pt == "agent":
                    text.append("@" + str(p.get("name", "")))
                elif pt == "subtask":
                    text.append(p.get("prompt", ""))
            m = _msg("user", "\n".join(x for x in text if x), attachments=att)
            if m["content"]:
                msgs.append(m)
            continue
        if info.get("role") != "assistant":
            continue
        mod = info.get("modelID")
        model = mod or model
        cur = {"text": [], "think": [], "calls": [], "results": []}

        def flush():
            if cur["text"] or cur["think"] or cur["calls"]:
                msgs.append(_msg("assistant", "\n".join(cur["text"]), reasoningContent="\n".join(cur["think"]),
                                 toolCalls=list(cur["calls"]), model=mod))
                msgs.extend(cur["results"])
            for v in cur.values():
                v.clear()

        for p in ps:  # one message spans several model calls; each "step" is one
            pt = p.get("type")
            if pt == "step-start":
                flush()
            elif pt == "text" and not p.get("ignored") and p.get("text"):
                cur["text"].append(p["text"])
            elif pt == "reasoning" and p.get("text"):
                cur["think"].append(p["text"])
            elif pt == "tool":
                st = p.get("state") or {}
                cur["calls"].append({"id": p.get("callID"), "function": {"name": p.get("tool"), "arguments": _args(st.get("input", {}))}})
                att = []
                cur["results"].append(_msg("tool", _oc_tool_output(st, att), toolCallId=p.get("callID"), attachments=att))
        flush()
    return msgs, model


def from_opencode_v2(db, sid, has_parts):
    msgs, model = [], None
    rows = db.execute("select id, type, data from session_message where session_id=? order by seq", (sid,)).fetchall()
    for mid, typ, data in rows:
        d = _j(data) or {}
        if typ == "user":
            att = []
            text = [d.get("text") or ""] + [_oc_content([{**f, "type": "file"}], att) for f in d.get("files") or [] if isinstance(f, dict)]
            m = _msg("user", "\n".join(x for x in text if x), attachments=att)
            if m["content"]:
                msgs.append(m)
        elif typ in ("synthetic", "skill") and d.get("text"):
            msgs.append(_msg("user", d["text"]))
        elif typ == "system" and d.get("text"):
            msgs.append(_msg("system", d["text"]))
        elif typ == "shell":
            out = d.get("output")
            out = out.get("output", "") if isinstance(out, dict) else (out or "")
            msgs.append(_msg("user", f"$ {d.get('command', '')}\n{out}".strip()))
        elif typ == "assistant":
            mod = (d.get("model") or {}).get("id") if isinstance(d.get("model"), dict) else d.get("model")
            model = mod or model
            content = d.get("content")
            if not content and has_parts:
                content = [_j(x) for (x,) in db.execute(
                    "select data from session_part where message_id=? order by ordinal", (mid,))]
            text, think, calls, results = [], [], [], []
            for c in content or []:
                if not isinstance(c, dict):
                    continue
                if c.get("type") == "text" and c.get("text"):
                    text.append(c["text"])
                elif c.get("type") == "reasoning" and c.get("text"):
                    think.append(c["text"])
                elif c.get("type") == "tool":
                    st = c.get("state") or {}
                    calls.append({"id": c.get("id"), "function": {"name": c.get("name"), "arguments": _args(st.get("input", {}))}})
                    att = []
                    results.append(_msg("tool", _oc_tool_output(st, att), toolCallId=c.get("id"), attachments=att))
            if text or think or calls:
                msgs.append(_msg("assistant", "\n".join(text), reasoningContent="\n".join(think), toolCalls=calls, model=mod))
                msgs.extend(results)
    return msgs, model


def from_opencode(path: str, sid: str):
    db = _open_db(path)
    t = _tables(db)
    try:
        if "session_v2" in t and db.execute("select 1 from session_v2 where id=?", (sid,)).fetchone():
            return from_opencode_v2(db, sid, "session_part" in t)
        return from_opencode_v1(db, sid)
    finally:
        db.close()


# Goose ----------------------------------------------------------------------
def goose_sessions(path: str, include_sub: bool = False):
    db = _open_db(path)
    size = dict(db.execute("select session_id, sum(length(content_json)) from messages group by session_id"))
    out = []
    for sid, name, upd, kind in db.execute("select id, name, updated_at, session_type from sessions"):
        if (kind in ("sub_agent", "hidden") and not include_sub) or not size.get(sid):
            continue
        out.append((_ms(upd), sid, name or "", size[sid]))
    db.close()
    return out


def _goose_result(r, att: list | None = None) -> str:
    if not isinstance(r, dict):
        return _text_of(r, att)
    if r.get("status") == "error":
        return "Error: " + _text_of(r.get("error"))
    v = r.get("value")
    return _text_of(v.get("content") if isinstance(v, dict) else v, att)


def from_goose(path: str, sid: str):
    db = _open_db(path)
    try:
        row = db.execute("select model_config_json from sessions where id=?", (sid,)).fetchone()
        model = (_j(row[0]) or {}).get("model_name") if row else None
        rows = db.execute("select role, content_json, metadata_json from messages where session_id=? "
                          "order by created_timestamp, id", (sid,)).fetchall()
    finally:
        db.close()
    msgs = []
    for role, cj, meta in rows:
        if (_j(meta) or {}).get("agentVisible") is False:  # shown in the app, never sent to the model
            continue
        text, think, calls, att = [], [], [], []
        for b in _j(cj) or []:
            bt = b.get("type") if isinstance(b, dict) else None
            if bt == "text":
                text.append(b.get("text", ""))
            elif bt == "thinking":
                think.append(b.get("thinking", ""))
            elif bt == "redactedThinking":
                think.append("[redacted thinking]")
            elif bt == "image":
                text.append(_text_of([b], att))
            elif bt == "document":
                text.append(f"[document: {b.get('name') or b.get('mimeType', '')}]")
            elif bt == "toolRequest":
                tc = b.get("toolCall") or {}
                v = tc.get("value") if tc.get("status") == "success" else {}
                calls.append({"id": b.get("id"), "function": {"name": (v or {}).get("name"),
                                                              "arguments": _args((v or {}).get("arguments", {}))}})
            elif bt == "toolResponse":
                seen = []
                msgs.append(_msg("tool", _goose_result(b.get("toolResult"), seen), toolCallId=b.get("id"), attachments=seen))
        if role == "assistant":
            if text or think or calls:
                msgs.append(_msg("assistant", "\n".join(x for x in text if x), reasoningContent="\n".join(think),
                                 toolCalls=calls, model=model, attachments=att))
        else:
            m = _msg("user", "\n".join(x for x in text if x), attachments=att)
            if m["content"]:
                msgs.append(m)
    return msgs, model


# Cursor (the editor) ----------------------------------------------------------
# Global state.vscdb, table cursorDiskKV: "composerData:<chat>" lists the
# chat's bubbles, and each bubble is "bubbleId:<chat>:<bubble>" (type 1 user,
# type 2 assistant). Old chats keep the bubbles inline under "conversation".
def cursor_sessions(path: str, include_sub: bool = False):
    db = _open_db(path)
    out = []
    if "cursorDiskKV" in _tables(db):
        for key, val in db.execute("select key, value from cursorDiskKV where key >= 'composerData:' and key < 'composerData;'"):
            d = _j(val)
            if not isinstance(d, dict):
                continue
            n = len(d.get("fullConversationHeadersOnly") or d.get("conversation") or [])
            if n < 2:
                continue
            out.append((_ms(d.get("lastUpdatedAt") or d.get("createdAt")), key.split(":", 1)[1],
                        d.get("name") or "", n * 2048))  # bubbles aren't read here, so size is a guess
    db.close()
    return out


def from_cursor(path: str, cid: str):
    db = _open_db(path)
    try:
        row = db.execute("select value from cursorDiskKV where key=?", ("composerData:" + cid,)).fetchone()
        d = (_j(row[0]) if row else None) or {}
        heads = d.get("fullConversationHeadersOnly")
        if heads:
            bubbles = []
            for h in heads:
                r = db.execute("select value from cursorDiskKV where key=?", (f"bubbleId:{cid}:{h.get('bubbleId')}",)).fetchone()
                if r and isinstance(_j(r[0]), dict):
                    bubbles.append(_j(r[0]))
        else:
            bubbles = [b for b in d.get("conversation") or [] if isinstance(b, dict)]
    finally:
        db.close()
    model = (d.get("modelConfig") or {}).get("modelName")
    msgs = []
    for b in bubbles:
        if b.get("type") == 1:
            att = []
            for im in b.get("images") or []:  # still on disk where it was attached from, or it's gone
                try:
                    with open(im["path"], "rb") as f:
                        raw = f.read(MAX_IMAGE + 1)
                    att.append({"type": image_kind(raw) or "", "data": base64.b64encode(raw).decode(), "name": ""})
                except (OSError, KeyError, TypeError):
                    continue
            m = _msg("user", "\n".join([b.get("text") or ""] + [IMG] * len(att)), attachments=att)
            if m["content"]:
                msgs.append(m)
            continue
        if b.get("type") != 2:
            continue
        mod = (b.get("modelInfo") or {}).get("modelName") or None
        model = mod or model
        th = b.get("thinking")
        think = (th.get("text") if isinstance(th, dict) else th) or ""
        text = b.get("text") or ""
        tf = b.get("toolFormerData") if isinstance(b.get("toolFormerData"), dict) else {}
        call = None
        if tf.get("name"):
            cid_ = tf.get("toolCallId") or b.get("bubbleId")
            call = {"id": cid_, "function": {"name": tf["name"], "arguments": _args(tf.get("rawArgs") or tf.get("params") or {})}}
        if not (text or think or call):
            continue
        prev = msgs[-1] if msgs else None
        if prev and prev["role"] == "assistant" and not prev.get("toolCalls"):
            if text:  # Cursor stores text, thinking and each tool call as separate bubbles
                prev["content"] = "\n".join(x for x in [prev["content"], text] if x)
            if think:
                prev["reasoningContent"] = "\n".join(x for x in [prev.get("reasoningContent", ""), think] if x)
            if call:
                prev["toolCalls"] = [call]
        else:
            msgs.append(_msg("assistant", text, reasoningContent=think, toolCalls=[call] if call else [], model=mod))
        if call:
            res = tf.get("result")
            val = _j(res) if isinstance(res, str) and res[:1] in "{[" else res
            if isinstance(val, dict) and isinstance(val.get("contents"), str):
                val = val["contents"]
            att = []
            out = (_text_of(val, att) or (res if isinstance(res, str) else _args(res))) if res else ""
            msgs.append(_msg("tool", out or f"[{tf.get('status') or 'no result'}]", toolCallId=call["id"], attachments=att))
    return msgs, model


# Cursor CLI (cursor-agent) ----------------------------------------------------
# ~/.cursor/chats/<hash>/<chat>/store.db: `meta` row "0" is hex-encoded JSON,
# `blobs` holds JSON messages plus protobuf "root" blobs listing them in order.
def _proto_fields(buf: bytes):
    out, pos = [], 0

    def varint(p):
        r, s = 0, 0
        while p < len(buf):
            b = buf[p]
            p += 1
            r |= (b & 0x7F) << s
            if b < 0x80:
                return r, p
            s += 7
            if s > 63:
                return None
        return None

    while pos < len(buf):
        k = varint(pos)
        if not k:
            return None
        key, pos = k
        field, wire = key >> 3, key & 7
        if wire == 0:
            v = varint(pos)
            if not v:
                return None
            out.append((field, v[0]))
            pos = v[1]
        elif wire == 2:
            n = varint(pos)
            if not n or n[1] + n[0] > len(buf):
                return None
            out.append((field, buf[n[1]:n[1] + n[0]]))
            pos = n[1] + n[0]
        elif wire == 1:
            pos += 8
        elif wire == 5:
            pos += 4
        else:
            return None
    return out if pos == len(buf) else None


def _cursor_cli_meta(db) -> dict:
    row = db.execute("select value from meta where key='0'").fetchone()
    try:
        v = row[0]
        return json.loads(bytes.fromhex(v if isinstance(v, str) else bytes(v).decode()).decode("utf-8")) if row else {}
    except (ValueError, TypeError):
        return {}


def cursor_cli_sessions(path: str, include_sub: bool = False):
    try:
        db = _open_db(path)
        meta = _cursor_cli_meta(db)
        db.close()
    except sqlite3.Error:
        return []
    return [(os.path.getmtime(path), "", meta.get("name") or "", os.path.getsize(path))]


def _user_queries(text: str) -> list[str]:
    """What stands between each <user_query> and its </user_query>, read once (see _clean)."""
    out, pos = [], 0
    while True:
        a = text.find("<user_query>", pos)
        b = text.find("</user_query>", a + 12) if a >= 0 else -1
        if b < 0:
            return out
        out.append(text[a + 12:b].strip())
        pos = b + 13


def from_cursor_cli(path: str, sid: str = ""):
    db = _open_db(path)
    try:
        model = _cursor_cli_meta(db).get("lastUsedModel")
        rows = db.execute("select id, data from blobs order by rowid").fetchall()
    finally:
        db.close()
    blobs, roots = {}, []
    for bid, data in rows:
        data = bytes(data) if not isinstance(data, str) else data.encode()
        if data[:1] == b"{":
            blobs[bid] = data
        else:
            roots.append(data)
    order, seen = [], set()
    for data in roots:  # every root still stored, oldest first: the newest alone drops summarized turns
        f = _proto_fields(data)
        if not f or not any(k == 26 and isinstance(v, int) for k, v in f):
            continue
        ids = [v.hex() for k, v in f if k == 1 and isinstance(v, bytes) and len(v) == 32]
        if not ids or not all(i in blobs for i in ids):
            continue
        for i in ids:
            if i not in seen:
                seen.add(i)
                order.append(i)
    msgs = []
    for i in order:
        m = _j(blobs[i])
        if not isinstance(m, dict) or ((m.get("providerOptions") or {}).get("cursor") or {}).get("isSummary"):
            continue
        role, content = m.get("role"), m.get("content")
        blocks = content if isinstance(content, list) else [{"type": "text", "text": content or ""}]
        if role == "user":
            text = _text_of([b for b in blocks if isinstance(b, dict) and b.get("type") == "text"])
            q = _user_queries(text)  # the typed request; the rest is machine details
            att = []
            marks = _text_of([b for b in blocks if isinstance(b, dict) and b.get("type") in ("image", "file") and _blob_of(b)], att)
            m2 = _msg("user", "\n".join(x for x in ["\n".join(q) if q else text, marks] if x), attachments=att)
            if m2["content"]:
                msgs.append(m2)
        elif role == "assistant":
            text, think, calls = [], [], []
            for b in blocks:
                bt = b.get("type") if isinstance(b, dict) else None
                if bt == "text" and b.get("text"):
                    text.append(b["text"])
                elif bt in ("reasoning", "redacted-reasoning"):
                    think.append(b.get("text") or "[redacted thinking]")
                elif bt == "tool-call":
                    calls.append({"id": b.get("toolCallId"), "function": {"name": b.get("toolName"),
                                                                       "arguments": _args(b.get("args", b.get("input", {})))}})
            if text or think or calls:
                msgs.append(_msg("assistant", "\n".join(text), reasoningContent="\n".join(think), toolCalls=calls))
        elif role == "tool":
            for b in blocks:
                if isinstance(b, dict) and b.get("type") == "tool-result":
                    out = b.get("result", b.get("output"))
                    if isinstance(out, dict) and "value" in out:
                        out = out["value"]
                    att = []
                    msgs.append(_msg("tool", out if isinstance(out, str) else _text_of(out, att) or _args(out),
                                     toolCallId=b.get("toolCallId"), attachments=att))
    return msgs, model


# Google Antigravity (agy) -----------------------------------------------------
# ~/.gemini/antigravity-cli/conversations/<id>.db holds one conversation. `steps` has
# a row for each thing that happened, in order, and its `step_payload` is a protobuf.
# The field numbers come from agy 1.6's own conversations and the message
# descriptors in its binary:
#   a step      1 type, 4 status, 5 metadata {4 tool call {1 id}, 12 execution id},
#               31 error {1, 2, 3 its text}
#   type 14     what the person sent: 19 {2 the text, 3 the same in parts {1 text}, 9 media}
#   type 15     the model's turn: 20 {1 text, 3 thinking, 5 thinking withheld,
#               7 tool calls {1 id, 2 name, 3 arguments as JSON}, 20 media}
#   type 132    a tool's result: 140 {2 {1 text, 4 media}}
#   type 101    a note put into the conversation: 114 {2 {1 heading}, 4 {3 sender, 4 text}, 6 media}
#   media       1 type, 2 the bytes, or 5 a copy under brain/<id>/, 23 {1 sha256}, 25 the file it came from
# `trajectory_metadata_blob` has the folder (7) and, for a subagent's conversation,
# its parent's id (5). `executor_metadata` has each turn's model (9 execution id,
# 10 {1 {28 name}}). The harness's prompt, its reminders, its own error notes (type
# 17) and its summaries of earlier turns (type 23) are left out. The app's folder,
# ~/.gemini/antigravity/conversations, is looked in too, for databases of this shape.
def _agy(buf) -> dict:
    """One protobuf message as {field number: [values]}."""
    out = {}
    if isinstance(buf, (bytes, bytearray, memoryview)):
        for k, v in _proto_fields(bytes(buf)) or []:
            out.setdefault(k, []).append(v)
    return out


def _agy_get(msg: dict, *path):
    """The first value down a path of field numbers, or None."""
    for i, k in enumerate(path):
        v = (msg.get(k) or [None])[0]
        if v is None or i == len(path) - 1:
            return v
        msg = _agy(v)


def _agy_str(msg: dict, *path) -> str:
    v = _agy_get(msg, *path)
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else ""


def _agy_path(uri: str) -> str:
    return urllib.request.url2pathname(uri[7:]) if uri.startswith("file://") else uri


def _agy_meta(db) -> dict:
    row = db.execute("select data from trajectory_metadata_blob limit 1").fetchone()
    return _agy(row[0]) if row else {}


def antigravity_sessions(path: str, include_sub: bool = False):
    try:
        db = _open_db(path)
        try:
            meta = _agy_meta(db)
            steps = db.execute("select count(*) from steps").fetchone()[0]
            depth = _agy_get(meta, 17)
            sub = bool(_agy_str(meta, 5)) or (isinstance(depth, int) and depth > 0)
            if "parent_references" in _tables(db):
                sub = sub or db.execute("select 1 from parent_references limit 1").fetchone() is not None
        finally:
            db.close()
    except sqlite3.Error:
        return []
    if not steps or (sub and not include_sub):
        return []
    mtime = os.path.getmtime(path)
    try:
        mtime = max(mtime, os.path.getmtime(path + "-wal"))  # where a running conversation's newest steps are
    except OSError:
        pass
    return [(mtime, "", "", os.path.getsize(path))]


def antigravity_folder(path: str) -> str | None:
    """The workspace an Antigravity conversation ran in."""
    try:
        db = _open_db(path)
        try:
            meta = _agy_meta(db)
        finally:
            db.close()
    except sqlite3.Error:
        return None
    return _agy_path(_agy_str(meta, 7) or _agy_str(meta, 1, 1)) or None


def _agy_media(buf, root: str, att: list) -> str:
    """What stands in the text for one piece of media. A picture's bytes go to att. They are
    in the conversation, or in the copy agy keeps beside it under brain/<id>/, or failing
    that in a file that still has the sha256 the conversation recorded. No other file is
    read, whatever path the conversation names."""
    m = _agy(buf)
    kind = _agy_str(m, 1)
    if kind and not kind.startswith("image/"):
        return f"[file left out: {kind}]"
    raw = _agy_get(m, 2)
    raw = raw[:MAX_IMAGE + 1] if isinstance(raw, bytes) else b""
    sha = _agy_str(m, 23, 1).lower()
    places = [_agy_str(m, 5)]
    if sha and not raw:
        cas = os.path.join(glob.escape(root), "media_cas", "cas")
        places += [_agy_str(m, 25)] + glob.glob(os.path.join(cas, sha + "*")) + glob.glob(os.path.join(cas, "*", sha + "*"))
    for n, p in enumerate(places):
        if raw:
            break
        try:
            p = os.path.realpath(_agy_path(p))
            agys = n == 0 and os.path.normcase(p).startswith(os.path.normcase(os.path.realpath(root)) + os.sep)
            if not (agys or sha):
                continue
            with open(p, "rb") as f:
                found = f.read(MAX_IMAGE + 1)
        except (OSError, ValueError):
            continue
        if agys or hashlib.sha256(found).hexdigest() == sha:
            raw = found
    if not raw:
        return "[image]"
    att.append({"type": image_kind(raw) or "", "data": base64.b64encode(raw).decode(), "name": ""})
    return IMG


def from_antigravity(path: str, sid: str = ""):
    db = _open_db(path)
    try:
        meta, tables = _agy_meta(db), _tables(db)
        models, model = {}, None
        if "executor_metadata" in tables:
            for (data,) in db.execute("select data from executor_metadata"):
                e = _agy(data)
                if _agy_str(e, 10, 1, 28):
                    models[_agy_str(e, 9)] = _agy_str(e, 10, 1, 28)
        if not models and "gen_metadata" in tables:  # a turn still running has no executor row yet
            for (data,) in db.execute("select data from gen_metadata order by idx"):
                g = _agy(data)
                model = _agy_str(g, 3, 28) or _agy_str(g, 1, 22) or _agy_str(g, 1, 19) or model
        rows = db.execute("select step_type, status, step_payload from steps order by idx").fetchall()
    finally:
        db.close()
    root = os.path.dirname(os.path.dirname(os.path.abspath(path)))
    parent = _agy_str(meta, 5)
    msgs = []
    for typ, status, payload in rows:
        step, att = _agy(payload), []
        md = _agy(_agy_get(step, 5))
        if typ == 14:
            u = _agy(_agy_get(step, 19))
            text = _agy_str(u, 2) or "\n".join(_agy_str(_agy(i), 1) for i in u.get(3, [])) or _agy_str(u, 1)
            pics = [_agy_media(m, root, att) for m in u.get(9, [])] + ["[image]"] * len(u.get(5, []))
            m = _msg("user", "\n".join(x for x in [text] + pics if x), attachments=att)
            if m["content"]:
                msgs.append(m)
        elif typ == 15:
            r = _agy(_agy_get(step, 20))
            calls = [{"id": _agy_str(c, 1), "function": {"name": _agy_str(c, 2), "arguments": _agy_str(c, 3) or _agy_str(c, 4) or "{}"}}
                     for c in map(_agy, r.get(7, []))]
            think = (_agy_str(r, 3) or _agy_str(r, 16)).rstrip() or ("[redacted thinking]" if _agy_get(r, 5) else "")
            text = "\n".join(x for x in [_agy_str(r, 1) or _agy_str(r, 8)] + [_agy_media(m, root, att) for m in r.get(20, [])] if x)
            mod = models.get(_agy_str(md, 12))
            model = mod or model
            if text or think or calls:
                msgs.append(_msg("assistant", text, reasoningContent=think, toolCalls=calls, model=mod, attachments=att))
        elif typ == 101:
            s = _agy(_agy_get(step, 114))
            sender, text = _agy_str(s, 4, 3), _agy_str(s, 4, 4)
            if not text:
                continue  # a reminder from the harness, not a message from an agent or a task
            pics = [_agy_media(m, root, att) for m in s.get(6, [])]
            if parent and sender == parent:  # a subagent is given its task by its parent, as a person would
                msgs.append(_msg("user", "\n".join([text] + pics), attachments=att))
            else:  # a subagent's reply, or a background task that finished
                head = _agy_str(s, 2, 1)
                msgs.append(_msg("system", "\n".join(([head + ":"] if head else []) + [text] + pics), attachments=att))
        elif _agy_str(md, 4, 1):  # a tool's result: type 132 for every tool agy 1.6 has
            res, err = _agy(_agy_get(step, 140, 2)), _agy(_agy_get(step, 31))
            text = _agy_str(res, 1) or _agy_str(err, 3) or _agy_str(err, 2) or _agy_str(err, 1)
            out = "\n".join(x for x in [text] + [_agy_media(m, root, att) for m in res.get(4, [])] if x)
            how = {6: "canceled", 7: "error", 12: "interrupted"}.get(status, "no result")
            msgs.append(_msg("tool", out or f"[{how}]", toolCallId=_agy_str(md, 4, 1), attachments=att))
    return msgs, model


SQLITE = {  # harness: (sessions in a database, converter)
    "cursor": (cursor_sessions, from_cursor),
    "cursor-cli": (cursor_cli_sessions, from_cursor_cli),
    "opencode": (opencode_sessions, from_opencode),
    "goose": (goose_sessions, from_goose),
    "antigravity": (antigravity_sessions, from_antigravity),
}


def sqlite_harness(path: str):
    """Which SQLite-backed harness wrote this database, or None."""
    try:
        db = _open_db(path)
        t = _tables(db)
        db.close()
    except sqlite3.Error:
        return None
    if "cursorDiskKV" in t:
        return "cursor"
    if {"meta", "blobs"} <= t:
        return "cursor-cli"
    if "session_v2" in t or {"session", "message", "part"} <= t:
        return "opencode"
    if {"sessions", "messages"} <= t:
        return "goose"
    if {"trajectory_meta", "steps", "trajectory_metadata_blob"} <= t:
        return "antigravity"
    return None


def from_sqlite(ref: str, images: bool = True):
    """(harness, model, messages, title) for "<database>#<session id>", or a
    database that holds a single session."""
    path, _, sid = ref.partition("#")
    harness = sqlite_harness(path)
    if not harness:
        raise ValueError(f"{path} isn't a Cursor, OpenCode or Goose database")
    lister, conv = SQLITE[harness]
    found = {s: title for _, s, title, _ in lister(path, True)}
    if not sid:
        if len(found) != 1:
            raise ValueError(f"{path} holds {len(found)} sessions; run `commontraces list` and pick one by number")
        sid = next(iter(found))
    msgs, model = conv(path, sid)
    return harness, model, finish(msgs, images), found.get(sid, "")


# ---------------------------------------------------------------------------
# Discovery: where harnesses keep sessions on disk.
# ---------------------------------------------------------------------------
HOME = os.path.expanduser("~")
SOURCES = {
    "claude-code": [os.environ.get("CLAUDE_CONFIG_DIR", f"{HOME}/.claude") + "/projects/**/*.jsonl"],
    "codex": [os.environ.get("CODEX_HOME", f"{HOME}/.codex") + "/sessions/**/*.jsonl",
              os.environ.get("CODEX_HOME", f"{HOME}/.codex") + "/archived_sessions/**/*.jsonl"],
    "gemini-cli": [f"{HOME}/.gemini/tmp/*/chats/*.json"],
    "qwen-code": [f"{HOME}/.qwen/projects/*/chats/*.jsonl"],
    "pi": [f"{HOME}/.pi/agent/sessions/**/*.jsonl"],
    "factory-droid": [f"{HOME}/.factory/sessions/**/*.jsonl"],
    "copilot-cli": [f"{HOME}/.copilot/session-state/**/*.jsonl"],
    "gemini-cli-log": [f"{HOME}/.gemini/tmp/*/chats/*.jsonl"],
    "continue": [f"{HOME}/.continue/sessions/*.json"],
    "cline": [f"{HOME}/.cline/data/tasks/*/api_conversation_history.json"] + [
        f"{base}/{app}/User/globalStorage/{ext}/tasks/*/api_conversation_history.json"
        for base in (f"{HOME}/.config", f"{HOME}/Library/Application Support", os.environ.get("APPDATA", "/nonexistent"))
        for app in ("Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium")
        for ext in ("saoudrizwan.claude-dev", "rooveterinaryinc.roo-cline", "kilocode.kilo-code")],
}


_XDG_DATA = os.environ.get("XDG_DATA_HOME") or f"{HOME}/.local/share"
_APPDATA = os.environ.get("APPDATA", "/nonexistent")
SQLITE_SOURCES = {
    "cursor": [f"{base}/Cursor/User/globalStorage/state.vscdb" for base in
               (os.environ.get("XDG_CONFIG_HOME") or f"{HOME}/.config", f"{HOME}/Library/Application Support", _APPDATA)],
    "cursor-cli": [f"{HOME}/.cursor/chats/*/*/store.db"],
    "opencode": [(os.environ.get("OPENCODE_DATA_DIR") or f"{_XDG_DATA}/opencode") + "/opencode*.db"],
    "goose": [f"{os.environ['GOOSE_PATH_ROOT']}/data/sessions/sessions.db"] if os.environ.get("GOOSE_PATH_ROOT") else [
        f"{_XDG_DATA}/goose/sessions/sessions.db",
        f"{HOME}/Library/Application Support/Block/goose/sessions/sessions.db",
        f"{_APPDATA}/Block/goose/data/sessions/sessions.db",
        f"{_APPDATA}/Block/goose/sessions/sessions.db"],
    "antigravity": [f"{HOME}/.gemini/antigravity-cli/conversations/*.db", f"{HOME}/.gemini/antigravity/conversations/*.db"],
}


def discover(include_subagents: bool = False, with_time: bool = False):
    found = []
    for harness, pats in SQLITE_SOURCES.items():
        lister = SQLITE[harness][0]
        for pat in pats:
            for db in glob.glob(pat):
                try:
                    for mtime, sid, _title, size in lister(db, include_subagents):
                        found.append((mtime, harness, f"{db}#{sid}" if sid else db, size))
                except sqlite3.Error:
                    continue  # locked mid-write, or a schema we don't know
    for harness, pats in SOURCES.items():
        for pat in pats:
            for p in glob.glob(pat, recursive=True):
                if not include_subagents and "/subagents/" in p.replace(os.sep, "/"):
                    continue
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if st.st_size > 200:
                    found.append((st.st_mtime, harness, p, st.st_size))
    found.sort(key=lambda x: x[0], reverse=True)
    return [(h, p, s, t) for t, h, p, s in found] if with_time else [(h, p, s) for _, h, p, s in found]


def _is_sqlite(path: str) -> bool:
    try:
        with open(path.partition("#")[0] if not os.path.exists(path) else path, "rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def own_names() -> list[tuple[str, str]]:
    """What this machine calls the person using it: their username, the machine's name, and the
    name and email git signs with. A session is full of them, and none has a shape a rule could
    know. Read here to be taken out, and sent nowhere."""
    import getpass
    import socket
    out = []
    try:
        users = {os.path.basename(HOME), getpass.getuser()}
    except (KeyError, OSError, ImportError):  # no such user, as in some containers
        users = {os.path.basename(HOME)}
    out += [(u, "USER") for u in sorted(users) if len(u) > 1 and u not in GENERIC_USERS]
    host = socket.gethostname().split(".")[0]
    # one that could be a word, or that a maker gives to every machine, tells nobody apart
    if len(host) >= 5 and re.search(r"[\d\-]", host) and not re.fullmatch(r"(?i)macbook-(?:pro|air)|ip(?:-\d+){4}|raspberry-?pi\d?", host):
        out.append((host, "HOST"))
    for f in (os.path.join(HOME, ".gitconfig"), os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config"), "git", "config")):
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                user = re.search(r"^\s*\[user\]([^\[]*)", fh.read(), re.M)
        except OSError:
            continue
        got = dict(re.findall(r"^\s*(name|email)\s*=\s*\"?([^\"\n#;]+?)\"?\s*$", user.group(1), re.M)) if user else {}
        if "@" in got.get("email", "") and not_example(got["email"]):
            out.append((got["email"], "EMAIL"))
        name = got.get("name", "")
        if len(name.split()) > 1:  # a full name, so "Mark" alone doesn't take every "mark" with it
            out.append((name, "PERSON"))
        elif len(name) >= 5 and name.lower() not in SERVICE_USERS | GENERIC_USERS:
            out.append((name, "USER"))
    return list(dict.fromkeys(out))


def prep(path: str, use_model: bool | None = None, images: bool | None = None) -> tuple[str, Redactor, str]:
    images = KEEP_IMAGES if images is None else images
    if _is_sqlite(path):
        harness, model, msgs, _title = from_sqlite(path, images)
    else:
        with open(path, encoding="utf-8", errors="replace") as f:
            raw = f.read()
        harness, model, msgs = detect_and_convert(raw, images)
    if not msgs:
        raise SystemExit(f"{path}: no messages found")
    sts = to_sts(harness, model, msgs)  # convert first: drops cwd, ids, metadata
    red = Redactor()
    out = red.spread(red.apply_structured(sts), own_names())  # what the rules found, wherever else it stands
    out, red.gitleaks = gitleaks_step(red, out)  # secrets the rules have no pattern for
    out, red.model = model_step(red, out, use_model)  # it doesn't read a picture's bytes (see PACKED)
    return out, red, harness


CACHE_VERSION = 9  # bump when what is kept about a session changes, so cached entries are redone


# ---------------------------------------------------------------------------
# Folders: which projects' sessions to show and share. Set with
# `commontraces include ~/oss` and `commontraces exclude ~/work`.
# ---------------------------------------------------------------------------
_DIR_KEY = re.compile(r'"(?:cwd|working_dir|workingDirectory|workspaceRoot|project_root|projectRoot|directory)"\s*:\s*'
                      r'"((?:/|~/|[A-Za-z]:\\\\)(?:[^"\\]|\\.){0,400})"')


def session_folder(ref: str) -> str | None:
    """The project folder a session ran in, if the harness records it."""
    db, _, sid = ref.partition("#")
    if not sid and _is_sqlite(db) and sqlite_harness(db) == "antigravity":
        return antigravity_folder(db)
    if sid and _is_sqlite(db):
        try:
            con = _open_db(db)
            try:
                for table in ("session_v2", "session", "sessions"):
                    cols = {r[1] for r in con.execute(f"pragma table_info({table})")}
                    for col in ("directory", "working_dir"):
                        if col in cols:
                            r = con.execute(f"select {col} from {table} where id=?", (sid,)).fetchone()
                            if r and r[0]:
                                return str(r[0])
            finally:
                con.close()
        except sqlite3.Error:
            return None
        return None
    try:
        with open(ref, "rb") as f:
            head = f.read(256 * 1024).decode("utf-8", "replace")
    except OSError:
        return None
    m = _DIR_KEY.search(head)
    if not m:
        return None
    try:
        return json.loads('"' + m.group(1) + '"')
    except ValueError:
        return m.group(1)


def _norm_dir(p: str) -> str:
    p = os.path.expanduser(p)
    p = os.path.normcase(os.path.normpath(p)) if p else p
    return p.replace("\\", "/")


def folder_matches(folder: str, pattern: str) -> bool:
    import fnmatch
    f, pat = _norm_dir(folder), _norm_dir(pattern)
    if any(ch in pat for ch in "*?["):
        return fnmatch.fnmatch(f, pat) or fnmatch.fnmatch(f, pat.rstrip("/") + "/*")
    return f == pat or f.startswith(pat.rstrip("/") + "/")


def folder_arg(f: str) -> str:
    """How a folder the user named is stored: absolute, with ~ for home. A pattern
    that starts with * matches anywhere and is kept as it is; any other relative
    name, pattern or not, is under the current folder."""
    f = f.strip()
    if f.startswith("*"):
        return f
    return short_dir(os.path.abspath(os.path.expanduser(f)))


def folder_allowed(folder: str | None, cfg: dict | None = None) -> bool:
    cfg = load_config() if cfg is None else cfg
    inc, exc = cfg.get("include") or [], cfg.get("exclude") or []
    if folder and any(folder_matches(folder, x) for x in exc):
        return False
    if inc:
        return bool(folder) and any(folder_matches(folder, x) for x in inc)
    return True


def short_dir(folder: str | None) -> str:
    if not folder:
        return "?"
    return "~" + folder[len(HOME):] if folder == HOME or folder.startswith((HOME + "/", HOME + os.sep)) else folder


def _summary_text(path: str) -> tuple[str, str, int, int]:
    """(converted text, first user message, message count, pictures). The first message
    is what lists show, to people and to agents, so keys and emails in it are replaced
    as they would be on upload."""
    if _is_sqlite(path):
        harness, model, msgs, _t = from_sqlite(path)
    else:
        with open(path, encoding="utf-8", errors="replace") as f:
            harness, model, msgs = detect_and_convert(f.read())
    first = next((m.get("content") for m in msgs if m.get("role") == "user"
                  and isinstance(m.get("content"), str) and m["content"].strip()), "") or ""
    first = Redactor().apply_rules(re.sub(r"\s+", " ", first).strip()[:400])
    return to_sts(harness, model, without_pictures(msgs)), first[:100], len(msgs), len(attachments(msgs))


def session_info(path: str, read: bool = True, cache: dict | None = None) -> dict:
    """Folder, first message and size for one session, cached by the file's size and time.
    read=False gives the folder only, without opening the session."""
    try:
        st = os.stat(path.partition("#")[0] if "#" in path and not os.path.exists(path) else path)
        stamp = f"{CACHE_VERSION}:{st.st_size}:{int(st.st_mtime)}"
    except OSError:
        stamp = ""
    key = path
    if cache is not None and key in cache and cache[key].get("stamp") == stamp and ("messages" in cache[key] or not read):
        return cache[key]
    info = {"stamp": stamp, "folder": session_folder(path)}
    if read:
        try:
            text, first, n, pics = _summary_text(path)
            info.update(first=first, messages=n, cleaned_bytes=len(text), images=pics)
            info["turns"] = _turns(text)  # for the reminder
        except (ValueError, OSError, sqlite3.Error, KeyError, TypeError) as e:
            info.update(first="", messages=0, unreadable=f"couldn't read it: {e}")
    if cache is not None:
        cache[key] = info
    return info


def _cache_file() -> pathlib.Path:
    return cache_dir() / "sessions.json"


def load_cache() -> dict:
    try:
        return json.loads(_cache_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_cache(c: dict) -> None:
    try:
        fd = os.open(str(_cache_file()), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(c, f)
    except OSError:
        pass


def parse_when(s: str, end: bool = False) -> float:
    """A time from `7d`, `12h`, `yesterday`, or a date like 2026-12-01, in local time.
    The units are the ones the list shows ages in: m, h, d, w, mo. As an end, a day
    means through the end of that day."""
    import datetime as dt
    text = s.strip().lower()
    now = dt.datetime.now()
    m = re.fullmatch(r"(\d+)\s*(mo|m|h|d|w)", text)
    if m:
        return now.timestamp() - int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400, "w": 7 * 86400, "mo": 30 * 86400}[m.group(2)]
    day = None
    if text in ("today", "yesterday"):
        day = now.date() - dt.timedelta(days=int(text == "yesterday"))
    elif re.fullmatch(r"\d{4}-\d{1,2}-\d{1,2}", text):
        try:
            day = dt.date(*map(int, text.split("-")))
        except ValueError:
            pass
    try:
        if day:
            return dt.datetime.combine(day + dt.timedelta(days=int(end)), dt.time()).timestamp()
        return dt.datetime.fromisoformat(s.strip()).timestamp()
    except (ValueError, OverflowError, OSError):
        raise SystemExit(f"Can't read {s!r} as a time. Use 7d, 12h, yesterday, or a date like 2026-12-01.") from None


def agent_matches(harness: str, name: str) -> bool:
    """`claude` finds claude-code, `gemini` both of Gemini's formats, `droid` factory-droid."""
    name = name.strip().lower()
    return bool(name) and (harness.startswith(name) or name in harness.split("-"))


def sessions(include_sub: bool = False, limit: int | None = 50, read: bool = True, all_folders: bool = False, *,
             folders=None, since: float | None = None, until: float | None = None, agents=None,
             progress=None) -> list[dict]:
    """Sessions on this machine, newest first, with folder and first message, after the
    include and exclude folders are applied. Numbers match `commontraces list`.

    folders, since, until and agents narrow it: sessions that ran in one of these
    folders (or below), were last active in that time, and came from one of these
    agents. progress(n) is called before each session is read, which is the slow part
    on a first run. With read=False a session nobody has read yet has no first message."""
    cfg = load_config()
    cache = load_cache()
    out = []
    found = discover(include_sub, with_time=True)
    # Sessions are sorted by when they last changed, so the order moves while agents
    # run. Remember this one: a number means what the last list showed.
    cache["order"] = [p for _, p, _, _ in found]
    want = [folder_arg(f) for f in folders or []]
    looked = 0
    try:
        for n, (h, p, size, mtime) in enumerate(found, 1):
            if limit and len(out) >= limit:
                break
            if since is not None and mtime < since:
                break  # newest first: nothing further down is recent enough
            if until is not None and mtime >= until:
                continue
            if agents and not any(agent_matches(h, a) for a in agents):
                continue
            info = session_info(p, read=False, cache=cache)
            if not all_folders and not folder_allowed(info["folder"], cfg):
                continue
            if want and not (info["folder"] and any(folder_matches(info["folder"], w) for w in want)):
                continue
            if read:
                looked += 1
                if progress:
                    progress(looked)
                info = session_info(p, read=True, cache=cache)
            out.append({"n": n, "harness": h, "path": p, "bytes": size, "folder": info.get("folder"),
                        "first": info.get("first", ""), "messages": info.get("messages"),
                        "cleaned_bytes": info.get("cleaned_bytes"),
                        "too_big": (info.get("cleaned_bytes") or 0) > MAX_TEXT, "images": info.get("images") or 0,
                        "modified": mtime})
    finally:  # keep what was read, even if you stop it halfway
        save_cache(cache)
    return out


def _age(t: float) -> str:
    s = max(0, int(time.time() - t))
    for n, u in ((86400 * 30, "mo"), (86400, "d"), (3600, "h"), (60, "m")):
        if s >= n:
            return f"{s // n}{u}"
    return "now"


# ---------------------------------------------------------------------------
# Talking to the site: config, login (device flow), upload, publish.
# ---------------------------------------------------------------------------
DEFAULT_SITE = "https://commontraces.org"


def config_path() -> pathlib.Path:
    if os.name == "nt":
        base = os.environ.get("APPDATA") or HOME
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config")
    return pathlib.Path(base) / "commontraces" / "config.json"


def load_config() -> dict:
    try:
        return json.loads(config_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_config(cfg: dict) -> None:
    p = config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    # The token is a password for your account: readable by you only.
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=1)
    os.replace(tmp, p)


def site_of(arg: str | None = None) -> str:
    cfg = load_config()
    # A login that was started and not approved yet names the site, so the command
    # after `login --json --site ...` finishes that login without --site again.
    pending = (cfg.get("pending") or {}).get("site")
    return (arg or os.environ.get("COMMONTRACES_SITE") or pending or cfg.get("site") or DEFAULT_SITE).rstrip("/")


def token_of(site: str, arg: str | None = None) -> str | None:
    if arg or os.environ.get("COMMONTRACES_TOKEN"):
        return arg or os.environ.get("COMMONTRACES_TOKEN")
    cfg = load_config()
    if cfg.get("token") and cfg.get("site", DEFAULT_SITE).rstrip("/") == site:
        return cfg["token"]
    return finish_login(site)


class SiteError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def call(site: str, method: str, path: str, body=None, token: str | None = None, timeout: float = 60):
    """JSON in, JSON out. Raises SiteError with the site's own message."""
    headers = {"Content-Type": "application/json", "Accept": "application/json",
               "User-Agent": f"commontraces/{__version__}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(site + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("error") or e.reason
        except ValueError:
            msg = e.reason
        raise SiteError(e.code, str(msg)) from None
    except urllib.error.URLError as e:
        reason = str(e.reason)
        if "CERTIFICATE_VERIFY_FAILED" in reason:
            reason += (". Python can't find your system's certificates. On a Mac with Python from python.org, "
                       "run 'Install Certificates.command' in its Applications folder, or install with uv.")
        raise SiteError(0, f"couldn't reach {site}: {reason}") from None


def device_start(site: str) -> dict:
    """Ask the site for a login code. It's remembered, so a later command can
    pick the login up once the code is approved (see finish_login)."""
    import socket
    host = re.sub(r"[^\w.\-]", "", socket.gethostname())[:40] or "this computer"
    d = call(site, "POST", "/api/device", {"label": f"commontraces cli on {host}"})
    d["url"] = site + d["verification_path_complete"]
    cfg = load_config()
    cfg["pending"] = {"site": site, "device_code": d["device_code"], "expires": time.time() + d.get("expires_in", 900),
                      "url": d["url"], "user_code": d["user_code"]}
    save_config(cfg)
    return d


def finish_login(site: str) -> str | None:
    """If a login was started here and has been approved since, save its token."""
    cfg = load_config()
    p = cfg.get("pending")
    if not p or p.get("site") != site:
        return None
    got = None
    if time.time() < p.get("expires", 0):
        try:
            got = call(site, "POST", "/api/device/token", {"device_code": p["device_code"]}, timeout=15)
        except SiteError as e:
            if e.status not in (403, 410):  # still waiting, or the site can't be reached right now
                return None
    cfg.pop("pending")
    if got:
        cfg.update(site=site, token=got["token"], name=got["name"])
    save_config(cfg)
    return got["token"] if got else None


def device_wait(site: str, d: dict) -> dict:
    """Poll until the code is approved on the site. Returns {"token", "name"}."""
    end = time.time() + d.get("expires_in", 900)
    while time.time() < end:
        time.sleep(d.get("interval", 2))
        if finish_login(site):
            return load_config()
        if not load_config().get("pending"):
            raise SiteError(403, "the login was cancelled on the site, or the code expired")
    raise SiteError(410, "the code expired; run `commontraces login` again")


def _can_open_browser() -> bool:
    if os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"):
        return False
    return sys.platform in ("darwin", "win32") or bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def login(site: str) -> dict:
    d = device_start(site)
    print(f"To log in, open this link on any device and approve the code {d['user_code']}:")
    print(f"\n  {d['url']}\n")
    if _can_open_browser():
        try:
            import webbrowser
            webbrowser.open(d["url"])
        except Exception:
            pass
    print("Waiting for you to approve it... (Ctrl-C to stop)")
    got = device_wait(site, d)
    print(f"Logged in to {site} as {got['name']}.")
    return got


def need_token(site: str, arg: str | None) -> str:
    tok = token_of(site, arg)
    if tok:
        return tok
    if not sys.stdin.isatty():
        raise SystemExit("Not logged in. Run `commontraces login` first.")
    print("You're not logged in yet.")
    return login(site)["token"]


def upload_draft(site: str, token: str, content: str, title: str, notes: str = "", outcome: str = "unsure",
                 anonymous: bool = False, auto: bool = False) -> dict:
    """Save a private draft. With a bucket, the file goes straight to it and only the
    metadata goes to the site. anonymous marks the draft to be published without your account on it. auto says
    nobody chose this session (`commontraces auto on`): the draft's page says so, and
    the site refuses it when earlier ones are going unread."""
    meta = {"title": title, "notes": notes, "outcome": outcome, "kind": "trace"}
    if auto:
        meta["auto"] = True
    if anonymous:
        meta["anonymous"] = True
    data = content.encode("utf-8")
    ask = {"bytes": len(data), **({"auto": True} if auto else {})}
    try:  # so the site can say "already here" before the file is sent
        ask["sha"] = msgs_sha(detect_and_convert(content)[2])
    except (ValueError, KeyError, TypeError):
        pass
    try:
        up = call(site, "POST", "/api/upload", ask, token)
    except SiteError as e:
        if e.status != 404:
            raise
        meta["content"] = content
    else:
        put = urllib.request.Request(up["url"], data=data, method="PUT", headers=up["headers"])
        try:
            urllib.request.urlopen(put, timeout=300).close()
        except urllib.error.URLError as e:
            raise SiteError(0, f"the upload to storage failed: {getattr(e, 'reason', e)}") from None
        meta["key"] = up["key"]
    res = call(site, "POST", "/api/draft", meta, token, timeout=300)
    res["review_url"] = site + res["review_url"]
    return res


def trace_id(said: str):
    """The id in what someone typed: a trace's id, or its link. Ids are ten random letters and
    digits. Traces from before that had a number, which still works. None if it's neither."""
    m = re.fullmatch(r"(?:.*/item/)?([A-Za-z0-9]{1,40})(?:\.jsonl)?/?(?:[?#].*)?", said.strip())
    return (int(m.group(1)) if m.group(1).isdigit() else m.group(1)) if m else None


def publish_draft(site: str, token: str, iid, anonymous: bool = False) -> dict:
    """Make a draft public. anonymous takes your account off it as it goes public; a
    draft uploaded with --anonymous is published that way without being asked again.
    Returns {"url", "anonymous"}."""
    body = {"confirm": "public"}
    if anonymous:
        body["anonymous"] = True
    # The site may read the draft once more before it lets it out, which takes a while.
    res = call(site, "POST", f"/api/item/{iid}/publish", body, token, timeout=150)
    return {"url": site + res["url"], "anonymous": bool(res.get("anonymous"))}


def cache_dir() -> pathlib.Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or HOME
    else:
        base = os.environ.get("XDG_CACHE_HOME") or os.path.join(HOME, ".cache")
    d = pathlib.Path(base) / "commontraces"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def resolve(target: str, include_sub: bool = False) -> str:
    """A session's path from a file path or a number from the last `commontraces list`."""
    if target.isdigit():
        found = load_cache().get("order") or [p for _, p, _ in discover(include_sub)]
        n = int(target)
        if not 1 <= n <= len(found):
            raise SystemExit(f"There's no session {n}; `commontraces list` shows {len(found)}.")
        return found[n - 1]
    return target


def default_name(path: str) -> str:
    base = path.rpartition("#")[2] if "#" in path else os.path.splitext(os.path.basename(path))[0]
    if os.path.basename(path) == "store.db":  # Cursor CLI: the chat's folder names it
        base = os.path.basename(os.path.dirname(path))
    return re.sub(r"[^\w.-]", "_", base.replace(".cleaned", ""))[:40]


def review_path(cleaned: str) -> str:
    return re.sub(r"\.cleaned\.jsonl$", "", cleaned) + ".review.json"


def pii_model_of(cleaned: str) -> str | None:
    """The model named in the file beside a cleaned one."""
    try:
        with open(review_path(cleaned), encoding="utf-8") as f:
            return (json.load(f).get("model") or {}).get("name")
    except (OSError, ValueError, AttributeError):
        return None


def offer_model() -> None:
    """Once, at the keyboard, before the first upload: put the privacy model in, for anyone
    whose install didn't. Ours goes in without a question, as the installer does it. A
    model of the torch kind is gigabytes, so that one is asked about. It's one try: if it
    fails or you stop it, the rules run alone until `commontraces model install`."""
    cfg = load_config()
    if model_ready() or cfg.get("model_asked") or not sys.stdin.isatty():
        return
    cfg["model_asked"] = True
    save_config(cfg)
    try:
        plan = model_plan()
    except RuntimeError:
        return
    if plan["kind"] == "torch":
        print("The rules catch keys, emails and phone numbers. A privacy model can also read each session,\n"
              "on this machine, and replace the names and addresses it finds.\n"
              f"It's a one-time download of about {model_size(plan)} ({pii_model()} and the libraries it runs on).\n"
              "It's slow without a graphics card: about 25 minutes for a 1 MB session on our test machine.")
        if not _ask("Install it now? [Y/n] ", "y").lower().startswith("y"):
            print("Skipped. `commontraces model install` adds it later.")
            return
    else:
        print(f"Installing the privacy model (one time, about {model_size(plan)} on disk).\n"
              "It runs on this machine and replaces names and addresses, which the pattern rules miss.")
    try:
        ok = model_install(print)
    except KeyboardInterrupt:
        ok = False
        print()
    if not ok:
        print("Continuing with the pattern rules only, which miss names and addresses.\n"
              "To add the model later: commontraces model install")


def write_review(cleaned: str, text: str, info: dict) -> str:
    """Beside a cleaned file, what the cleaning did and what it wasn't sure of, for a
    person or their agent to check before uploading. It holds nothing that isn't in
    the cleaned file: a value that was taken out is named only by its placeholder."""
    lines = text.split("\n")
    model = dict(info["model"])
    unsure = model.pop("unsure", [])
    for u in unsure:  # where to look: the first line of the cleaned file it is on
        u["line"] = next((i + 1 for i, ln in enumerate(lines) if u["text"] in ln), None)
    d = {"about": "What cleaning did to one session, for you or your agent to check before it is uploaded. "
                  "Values that were taken out appear only as their placeholders.",
         "session": info["source"], "cleaned": cleaned, "pictures": info["image_dir"],
         "model": model, "gitleaks": info.get("gitleaks"),
         "replaced": [{"placeholder": x["placeholder"], "kind": x["kind"], "times": x["times"]} for x in info["redacted"]],
         "unsure": unsure, "secret_lines": info["secret_lines"],
         "next": [f"Read {cleaned}. Look hardest at what people typed and at tool output from databases, logs and mail.",
                  "Check each entry under unsure: the model tagged it and left it in.",
                  f"commontraces redact {cleaned} \"text to take out\"   (every place it appears)",
                  "Delete a picture's file to leave that picture out.",
                  f"commontraces upload {cleaned} --title \"...\" --yes   (a private draft; nothing is public until it's published)"]}
    dest = review_path(cleaned)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=1, ensure_ascii=False)
    return dest


def clean_words(words: list[str], trace: str = "", known=(), own=(), scan: bool = False) -> list[str]:
    """Clean what goes public beside a trace: its title, its notes, a comment. People write
    these by hand after the trace was cleaned, so nothing else has read them. trace is the
    cleaned trace, so the numbers go on from the ones in it; known is what cleaning it
    replaced (see Redactor.replaced), so the same name gets the same placeholder. scan also
    asks gitleaks, where it can run."""
    red = Redactor()
    for x in known:
        red.map[x["value"]], red.seen[x["value"]] = x["placeholder"], [x["kind"], 0]
    for lab, n in re.findall(r"\[([A-Z][A-Z_]*)_(\d+)\]", trace):
        red.counts[lab] = max(red.counts.get(lab, 0), int(n))
    text = "\n".join(json.dumps({"type": "message", "message": {"role": "user", "content": w}}, ensure_ascii=False) for w in words) + "\n"
    text = red.apply_secrets(text, [x["value"] for x in known if x["kind"] == "secret" and len(x["value"]) >= 6], "repeated")
    text = red.apply_values(text, [(x["value"], x["placeholder"][1:].rpartition("_")[0]) for x in known
                                   if x["kind"] != "secret" and not x["placeholder"].startswith("[USER_")], "repeated")
    text = red.spread(red.apply_structured(text), own, trace if known else "")  # only a known name is judged by the trace
    if scan:
        text = gitleaks_step(red, text)[0]
    return [r["message"]["content"] for r in _lines(text)]


def redact_file(path: str, values: list[str], label: str = "PRIVATE") -> dict:
    """Replace strings everywhere in a cleaned file, the way the cleaning itself does:
    whole words, inside tool arguments too, with placeholders numbered on from the
    ones already there. Returns {value: how many places, or why not}."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    red = Redactor()
    for lab, n in re.findall(r"\[([A-Z][A-Z_]*)_(\d+)\]", text):
        red.counts[lab] = max(red.counts.get(lab, 0), int(n))
    done = {}
    for v in values:
        v = v.strip()
        why = Redactor.unsafe_value(v)
        new = text if why else red.apply_values(text, [(v, label)], "review", everywhere=True)
        done[v] = why or (red.seen[v][1] if new != text else 0)
        text = new
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return done


def record_upload(res: dict) -> None:
    """Keep a line on this machine for each upload, so you can always see what left it
    (`commontraces log`)."""
    line = {"time": int(time.time()), "session": res.get("source"), "draft": res.get("id"), "url": res.get("review_url"),
            "title": res.get("title"), "published": res.get("url"), "replaced": res.get("replaced"),
            "model": res.get("model"), "pictures": res.get("images") or 0, "anonymous": bool(res.get("anonymous"))}
    try:
        dest = config_path().parent / "uploads.jsonl"
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
    except OSError:
        pass


def prepare(target: str, use_model: bool | None = None, include_sub: bool = False, out: str | None = None) -> dict:
    """Clean one session and write it to a file. A .cleaned.jsonl file is taken as it is,
    so edits you made to it are kept."""
    path = resolve(target, include_sub)
    cache = load_cache()
    made = cache.setdefault("cleaned", {})  # cleaned file -> the session and folder it came from
    if path.endswith(".cleaned.jsonl") and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            text = f.read()
        image_dir = picture_folder(path) if os.path.isdir(picture_folder(path)) else None
        text = pictures_in(text, path)  # the pictures are files beside it; one you deleted stays out
        dest, by, harness, redacted = path, {}, "cleaned file", []
        model, on_disk, gl = None, None, None  # it was cleaned when it was made; what you changed since is kept
        try:  # which model that was is in the file beside it
            with open(review_path(path), encoding="utf-8") as f:
                cleaned_by = ((json.load(f).get("model") or {}).get("ran") or None) and pii_model_of(path)
        except (OSError, ValueError, AttributeError):
            cleaned_by = None
        # The folder it came from still counts after you've edited the file: an excluded one stays excluded.
        source, folder = (list(made.get(os.path.abspath(path)) or []) + [path, None])[:2]
    else:
        text, red, harness = prep(path, use_model)
        model, gl = red.model, red.gitleaks
        cleaned_by = model["name"] if model["ran"] else None
        source, folder = path, session_folder(path)
        by, redacted = {}, red.replaced()
        for x in red.findings:
            by[x["label"].lower()] = by.get(x["label"].lower(), 0) + 1
        dest = out or str(cache_dir() / (default_name(path) + ".cleaned.jsonl"))
        on_disk, image_dir = pictures_out(text, dest) if dest.endswith(".cleaned.jsonl") else (text, None)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(on_disk)
        made[os.path.abspath(dest)] = [path, folder]
    # Rows where a secret still shows, to the rules or to gitleaks. A file cleaned earlier is
    # read by gitleaks again here: it may have been made before gitleaks was a pass.
    still = (gl.get("left") or []) if gl is not None else [h["line"] for h in (gitleaks_ready()[0] and gitleaks_left(text)) or []]
    left = sorted({h["line"] for h in scan_secrets(text)} | set(still))
    msgs = [r["message"] for r in _lines(text) or [] if isinstance(r, dict) and isinstance(r.get("message"), dict)]
    first = next((m.get("content") for m in msgs if m.get("role") == "user" and isinstance(m.get("content"), str)
                  and m.get("content").strip()), "") or ""
    title = re.sub(r"\s+", " ", first).strip()
    if len(title) > 80:  # cut at a word, not through one
        title = title[:80].rsplit(" ", 1)[0].rstrip(" ,;:.-")
    save_cache(cache)
    size = len(text.encode())
    words = size - sum(len(a.get("data") or "") for a in attachments(msgs))  # everything but the pictures
    review = review_path(dest) if dest.endswith(".cleaned.jsonl") else None
    if review and on_disk is not None:
        write_review(dest, on_disk, {"source": source, "image_dir": image_dir, "model": model,
                                     "gitleaks": gl, "redacted": redacted, "secret_lines": left})
    elif review and not os.path.exists(review):
        review = None
    return {"path": dest, "source": source, "harness": harness, "replaced": by, "secret_lines": left,
            "model": model, "gitleaks": gl, "cleaned_by": cleaned_by, "review": review,
            "messages": len(msgs), "bytes": size, "text_bytes": words, "suggested_title": title, "folder": folder,
            "text": text, "redacted": redacted,
            "images": len(attachments(msgs)), "image_dir": image_dir if attachments(msgs) else None,
            "left_out": sum(len(LEFT_OUT.findall(m.get("content") or "")) for m in msgs),
            # a turn is one thing the person asked; tokens are an estimate (see thanks)
            "turns": sum(1 for m in msgs if m.get("role") == "user"), "tokens": words // 4,
            "not_a_session": not_a_session(session_text(msgs))}


def redacted_of(path: str) -> list[dict]:
    """What cleaning a session replaces, for showing to its owner. [] if it can't be read."""
    try:
        return prep(path, False)[1].replaced()
    except (ValueError, OSError, sqlite3.Error, KeyError, TypeError, SystemExit):
        return []


def replaced_lines(items: list[dict]) -> list[str]:
    """One line for each replaced value: the placeholder, then what it stood for.
    A key is cut short: enough to tell which one it is, without the whole key on screen."""
    def shown(x):
        v = re.sub(r"\s+", " ", x["value"])
        if x["kind"] == "secret":
            return v[:6] + "…" + v[-4:] if len(v) > 16 else v[:3] + "…"
        return v if len(v) <= 70 else v[:67] + "…"
    w = max((len(x["placeholder"]) for x in items), default=0)
    return [f"{x['placeholder']:{w}s}  {shown(x)}" + (f"  ({x['times']} times)" if x["times"] > 1 else "") for x in items]


def _ask(q: str, default: str = "") -> str:
    try:
        a = input(q).strip()
    except EOFError:
        return default
    return a or default


# ---------------------------------------------------------------------------
# MCP server: `commontraces mcp` speaks the Model Context Protocol over stdio,
# so an agent can find, clean, review and upload sessions for you.
# ---------------------------------------------------------------------------
MCP_TOOLS = [
    {"name": "list_sessions",
     "description": ("List coding-agent sessions on this machine, newest first, numbered for prepare_session. Each has "
                     "its project folder and first message. The user's include and exclude folders apply."),
     "inputSchema": {"type": "object", "properties": {
         "limit": {"type": "integer", "description": "how many to list (default 20, or 100 when you narrow it)"},
         "by_folder": {"type": "boolean", "description": ("count the sessions by folder instead of listing them. Start "
                                                          "here: it shows where the user's sessions are, so you can ask "
                                                          "which ones they want to share")},
         "folder": {"type": "string", "description": "only sessions that ran in this folder or below"},
         "since": {"type": "string", "description": "only sessions active since then: 7d, 12h, yesterday, or 2026-12-01"},
         "until": {"type": "string", "description": "only sessions last active before then; a date includes that day"},
         "agent": {"type": "string", "description": "only this agent's sessions, e.g. codex or claude-code"},
         "include_subagents": {"type": "boolean"},
         "all_folders": {"type": "boolean", "description": "ignore the user's include and exclude folders"}}}},
    {"name": "prepare_session",
     "description": ("Convert one session to the shared trace format and redact keys, tokens, emails, phone numbers and "
                     "usernames, all on this machine. Writes a .cleaned.jsonl file and returns its path. Nothing is sent. "
                     "Before uploading, read the whole file and remove anything private the rules missed: people's names, "
                     "company or customer names, internal hostnames and URLs, private repo names, file contents that "
                     "aren't the user's to share. Edit the file in place; upload_draft sends it as it is."),
     "inputSchema": {"type": "object", "required": ["session"], "properties": {
         "session": {"type": "string", "description": "a number from list_sessions, a file path, or database#id"},
         "use_model": {"type": "boolean", "description": "the privacy model, which runs on this machine. Left out, "
                                                         "it runs if `commontraces model install` has added it"}}}},
    {"name": "upload_draft",
     "description": ("Upload a .cleaned.jsonl file as a PRIVATE draft on the user's account and return its review link. "
                     "Only for a session the user agreed to share, and after you've read the file and found nothing "
                     "private left in it. Drafts aren't public: publish_draft makes one public."),
     "inputSchema": {"type": "object", "required": ["path", "title"], "properties": {
         "path": {"type": "string"}, "title": {"type": "string", "description": "what the agent was asked to do"},
         "notes": {"type": "string", "description": "did it work, and where it went wrong"},
         "outcome": {"type": "string", "enum": ["worked", "partly", "failed", "unsure"]},
         "anonymous": {"type": "boolean", "description": ("mark the draft to be published without the user's account on "
                                                          "it. Only if the user asked for that: they can't delete it "
                                                          "once it's public")},
         "force": {"type": "boolean", "description": ("upload a session from a folder the user excluded. Only if the "
                                                      "user says to share this one anyway")}}}},
    {"name": "publish_draft",
     "description": ("Make a draft PUBLIC: anyone can read and download it, and that can't be undone. Only for a session "
                     "the user agreed to publish. Their yes to the list of sessions you proposed counts, if you told them "
                     "the sessions would be published. Otherwise ask first."),
     "inputSchema": {"type": "object", "required": ["id"], "properties": {
         "id": {"type": "string", "description": "the draft's id, as upload_session gave it"},
         "anonymous": {"type": "boolean", "description": ("take the user's account off the trace as it goes public. Nobody "
                                                          "but an admin can delete it after that, so only when the user "
                                                          "asked for it")}}}},
    {"name": "folders",
     "description": ("Show or change which project folders' sessions are shared. include limits sessions to those folders; "
                     "exclude hides them. Change them only when the user asks."),
     "inputSchema": {"type": "object", "properties": {
         "include": {"type": "array", "items": {"type": "string"}, "description": "folders to add to include"},
         "exclude": {"type": "array", "items": {"type": "string"}, "description": "folders to add to exclude"},
         "remove": {"type": "array", "items": {"type": "string"}, "description": "folders to take off both lists"}}}},
    {"name": "account",
     "description": "Whether this machine is logged in, as whom, and the user's open drafts.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "login",
     "description": ("Start logging this machine in. Returns a link and a code for the user to approve in any browser; "
                     "show both to the user. Once they've approved it, the next tool call is logged in."),
     "inputSchema": {"type": "object", "properties": {}}},
]


def mcp_call(name: str, args: dict) -> str:
    if name not in {t["name"] for t in MCP_TOOLS}:
        raise KeyError(name)
    site = site_of()
    if name == "list_sessions":
        flt = {}
        if args.get("folder"):
            flt["folders"] = [str(args["folder"])]
        if args.get("since"):
            flt["since"] = parse_when(str(args["since"]))
        if args.get("until"):
            flt["until"] = parse_when(str(args["until"]), end=True)
        if args.get("agent"):
            flt["agents"] = [str(args["agent"])]
        if args.get("by_folder"):
            rows = sessions(bool(args.get("include_subagents")), None, all_folders=bool(args.get("all_folders")), **flt)
            return json.dumps(by_folder(rows, int(args.get("limit") or 40)), indent=1)
        rows = sessions(bool(args.get("include_subagents")), int(args.get("limit") or (100 if flt else 20)),
                        all_folders=bool(args.get("all_folders")), **flt)
        return json.dumps(rows, indent=1) if rows else "No sessions found (check the folders tool for include/exclude)."
    if name == "folders":
        cfg = load_config()
        gone = {folder_arg(str(f)) for f in args.get("remove") or []}
        for key in ("include", "exclude"):
            have = list(cfg.get(key) or [])
            for f in args.get(key) or []:
                if folder_arg(str(f)) not in have:
                    have.append(folder_arg(str(f)))
            cfg[key] = [x for x in have if x not in gone]
        if any(args.get(k) for k in ("include", "exclude", "remove")):
            save_config(cfg)
        return json.dumps({"include": cfg.get("include") or [], "exclude": cfg.get("exclude") or []})
    if name == "prepare_session":
        r = prepare(str(args["session"]), args.get("use_model") if isinstance(args.get("use_model"), bool) else None, True)
        r["folder_allowed"] = folder_allowed(r["folder"])
        r.pop("text")
        r.pop("redacted")  # the original values stay out of an agent's context
        r["next"] = ("Read the whole file at path, and fix anything private the rules missed by editing the file. If the "
                     "user has agreed to publish this session, call upload_draft and then publish_draft. If they haven't, "
                     "tell them what you found and ask first.")
        return json.dumps(r, indent=1)
    tok = token_of(site)
    if name == "login":
        if tok:
            return "This machine is already logged in. Use the account tool to see as whom."
        d = device_start(site)
        return (f"Ask the user to open {d['url']} in any browser and approve the code {d['user_code']}. It lasts 15 "
                f"minutes. Once they have, call the account tool: the login completes by itself.")
    if name == "account":
        if not tok:
            p = load_config().get("pending")
            return ("Not logged in yet: waiting for the user to approve " + p["user_code"] + " at " + p["url"]) if p \
                else "Not logged in. Use the login tool."
        me = call(site, "GET", "/api/me", token=tok)
        me["site"] = site
        return json.dumps(me, indent=1)
    if not tok:
        return "Not logged in. Use the login tool first."
    if name == "upload_draft":
        path = str(args["path"])
        if not path.endswith(".cleaned.jsonl"):
            return "Upload the .cleaned.jsonl file that prepare_session wrote, after reading it."
        res = upload_one(site, tok, path, title=str(args["title"]), notes=str(args.get("notes") or ""),
                         outcome=str(args.get("outcome") or "unsure"), yes=True, force=bool(args.get("force")),
                         interactive=False, out=lambda *_: None, anonymous=bool(args.get("anonymous")))
        if not res["uploaded"]:
            return "Not uploaded: " + res["stopped"].replace("use --force to upload anyway", "call again with force to upload anyway")
        return (f"Saved as private draft {res['id']}. Publish it with publish_draft if the user agreed to that. If not, "
                f"they can read it and publish it at {res['review_url']}. A draft that isn't published is deleted after {DRAFT_DAYS} days."
                + (" It's set to be published anonymously." if res.get("anonymous") else ""))
    if name == "publish_draft":
        res = publish_draft(site, tok, trace_id(str(args["id"])) or args["id"], bool(args.get("anonymous")))
        return ("Published anonymously: " + res["url"] + ". It's no longer tied to the user's account, so they can't "
                "delete it.") if res["anonymous"] else "Published: " + res["url"]
    raise KeyError(name)


def serve_mcp() -> int:
    out = sys.stdout

    def send(msg):
        out.write(json.dumps(msg) + "\n")
        out.flush()
    sys.stdout = sys.stderr  # anything printed by mistake must not corrupt the protocol
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            req = json.loads(line)
        except ValueError:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            continue
        mid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
        if mid is None:
            continue  # a notification
        if method == "initialize":
            res = {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                   "capabilities": {"tools": {}},
                   "serverInfo": {"name": "commontraces", "version": __version__},
                   "instructions": ("Helps the user share their coding-agent sessions on commontraces, a public "
                                    "dataset. The workflow: show the user where their sessions are (list_sessions "
                                    "with by_folder) and which ones you'd share, ask if that's what they want, and "
                                    "wait for their answer. Then prepare each session they agreed to "
                                    "(prepare_session runs the rules and the privacy model on this machine), read "
                                    "each prepared file, and upload it as a private draft if nothing private is "
                                    "left in it. Never publish without the user's explicit go-ahead.")}
        elif method == "tools/list":
            res = {"tools": MCP_TOOLS}
        elif method == "tools/call":
            try:
                text = mcp_call(params.get("name", ""), params.get("arguments") or {})
                res = {"content": [{"type": "text", "text": text}]}
            except KeyError as e:
                send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool or missing argument {e}"}})
                continue
            except (SiteError, OSError, ValueError, SystemExit) as e:
                res = {"content": [{"type": "text", "text": f"Error: {e}"}], "isError": True}
        elif method == "ping":
            res = {}
        else:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"no method {method}"}})
            continue
        send({"jsonrpc": "2.0", "id": mid, "result": res})
    return 0


def by_folder(rows: list[dict], most: int | None = None) -> dict:
    """Sessions counted by the folder they ran in, the folder with the most first: where
    someone's sessions are, in a few lines. rows are newest first, as `sessions` gives them.
    With `most`, only that many folders are given, and the rest are counted."""
    groups: dict = {}
    for r in rows:
        g = groups.setdefault(r["folder"] or "", {"folder": r["folder"], "sessions": 0, "too_big": 0,
                                                  "last_active": r["modified"],
                                                  "latest": re.sub(r"\s+", " ", r["first"] or "")[:80]})
        g["sessions"] += 1
        g["too_big"] += bool(r.get("too_big"))
    folders = sorted(groups.values(), key=lambda g: (-g["sessions"], -g["last_active"]))
    out = {k: sum(g[k] for g in folders) for k in ("sessions", "too_big")}
    shown = folders[:most] if most else folders
    out.update(folders=shown, more_folders=len(folders) - len(shown), more_sessions=sum(g["sessions"] for g in folders[len(shown):]))
    return out


def print_by_folder(s: dict) -> None:
    n, f = s["sessions"], len(s["folders"]) + s["more_folders"]
    print(f"{n} session{'' if n == 1 else 's'} in {f} folder{'' if f == 1 else 's'}."
          + (f" {s['too_big']} {'is' if s['too_big'] == 1 else 'are'} too big for the site." if s["too_big"] else ""))
    print(f"\n{'sessions':>8s}  {'last':>4s}  {'folder':34s}  newest session")
    for g in s["folders"]:
        print(f"{g['sessions']:>8d}  {_age(g['last_active']):>4s}  {short_dir(g['folder'])[:34]:34s}  {g['latest'][:60]}")
    if s["more_folders"]:
        print(f"\n{s['more_folders']} more folder{'' if s['more_folders'] == 1 else 's'} hold{'s' if s['more_folders'] == 1 else ''} "
              f"{s['more_sessions']} session{'' if s['more_sessions'] == 1 else 's'}. `-n {f}` shows every folder.")
    print("\n`commontraces list --folder <folder>` lists one folder's sessions.")


TOO_BIG_MARK = "[too big] "  # before a session's first message, in a list


def print_sessions(rows: list[dict]) -> None:
    for r in rows:
        print(f"{r['n'] or '-':>4}  {_age(r['modified']):>4s}  {r['harness']:13s} {short_dir(r['folder'])[:34]:34s}  "
              f"{(TOO_BIG_MARK if r.get('too_big') else '') + (r['first'] or '')[:60]}")


def refusal(r: dict, force: bool = False) -> str | None:
    """Why a cleaned session (what prepare returns) is never uploaded as it stands, or None."""
    folder = r["folder"]
    if r["secret_lines"]:
        return (f"lines {r['secret_lines']} of {r['path']} still look like secrets to the rules or to gitleaks; "
                "edit the file and upload it again")
    if r["text_bytes"] > MAX_TEXT or r["bytes"] > MAX_UPLOAD:
        return f"it's {r['text_bytes'] / 1e6:.0f} MB of text after cleaning, and the site takes traces up to {MAX_TEXT // 2 ** 20} MB"
    if r["not_a_session"]:
        return f"this doesn't read like an agent session: {r['not_a_session']}"
    if folder and not folder_allowed(folder) and not force:
        excluded = any(folder_matches(folder, x) for x in load_config().get("exclude") or [])
        return (f"{short_dir(folder)} " + ("is excluded by" if excluded else "isn't one of the folders you included in")
                + " your folder settings (use --force to upload anyway)")
    return None


def upload_one(site: str, tok: str, target: str, *, title: str | None = None, notes: str = "", outcome: str = "unsure",
               yes: bool = False, force: bool = False, model: bool | None = None, include_sub: bool = False,
               interactive: bool = True, out=print, anonymous: bool = False,
               auto: bool = False, publish: bool = False) -> dict:
    """Clean and upload one session as a private draft. With publish, make it public
    right after. Returns a result dict.

    Scripts and agents must pass yes. auto is for uploads nobody chose
    (`commontraces auto on`). It never uploads a file that still shows a secret to the
    rules or to gitleaks, is over the size limit, or comes from an excluded folder
    (without force)."""
    if interactive and model is None:
        offer_model()
    r = prepare(target, model, include_sub)
    res = {"path": r["path"], "source": r["source"], "harness": r["harness"], "replaced": r["replaced"],
           "folder": r["folder"], "uploaded": False, "images": r["images"], "image_dir": r["image_dir"]}

    def stop(why):
        res["stopped"] = why
        return res
    out(f"Cleaned {r['messages']} messages ({r['harness']}). Replaced: "
        + (", ".join(f"{k} {v}" for k, v in sorted(r["replaced"].items())) or "nothing"))
    out(f"The cleaned copy is at {r['path']}")
    mo = r["model"]
    res["model"] = r["cleaned_by"]
    if mo and mo["ran"]:
        res["unsure"] = len(mo["unsure"])
        out(f"The privacy model replaced {mo['replaced']} more value{'' if mo['replaced'] == 1 else 's'}."
            + (f" It tagged {len(mo['unsure'])} it wasn't sure of and left them in: see \"unsure\" in {r['review']}" if mo["unsure"] else ""))
    elif mo:
        res["model_skipped"] = mo["why"]
        out(f"The privacy model didn't run ({mo['why']}), so only the rules cleaned this one.")
    gl = r.get("gitleaks")
    if gl and not gl["ran"]:
        res["gitleaks_skipped"] = gl["why"]
        out(f"gitleaks didn't run ({gl['why']}), so only the cli's own patterns looked for secrets.")
    if r["review"]:
        res["review"] = r["review"]
    if r["images"]:
        out(f"Its {r['images']} picture{'' if r['images'] == 1 else 's'}: {r['image_dir']}"
            + (f" ({r['left_out']} more left out)" if r["left_out"] else "")
            + ". Look at each one. Delete a file to leave that picture out, or pass --no-images.")
    if refusal(r, force):
        return stop(refusal(r, force))
    if not interactive and not yes:
        return stop("read the file, then run again with --yes to upload it" + (" and publish it" if publish else " as a private draft"))
    title = title or (_ask(f"Title [{r['suggested_title']}]: ", r["suggested_title"]) if interactive else r["suggested_title"])
    if len((title or "").strip()) < 4:
        return stop("give it a title of a few words with --title")
    said = (title.strip(), notes)
    title, notes = clean_words([title.strip(), notes], r["text"], r["redacted"], own_names(), scan=True)
    if (title, notes) != said:
        out("Replaced private details in the " + " and the ".join(w for w, a, b in zip(("title", "notes"), said, (title, notes)) if a != b)
            + f". The title is now: {title[:120]}")
    d = upload_draft(site, tok, r["text"], title.strip()[:120], notes, outcome, anonymous=anonymous,
                     **({"auto": True} if auto else {}))
    remind_uploaded(r["source"])
    res.update(uploaded=True, id=d["id"], review_url=d["review_url"], title=title.strip()[:120], anonymous=anonymous,
               turns=r["turns"], tokens=r["tokens"])
    if publish:  # the draft is there either way: a publish that fails leaves it for the person
        try:
            res.update(published=True, url=publish_draft(site, tok, d["id"], anonymous)["url"])
        except SiteError as e:
            res["not_published"] = str(e)
    record_upload(res)
    if res.get("url"):
        out(f"Published: {res['url']}")
        if anonymous:
            out("It went up anonymously: it isn't tied to your account, and you can't delete it.")
        return res
    out(f"Saved as private draft {d['id']}: {d['review_url']}")
    if res.get("not_published"):
        out(f"It wasn't published: {res['not_published']}")
    if anonymous:
        out("It's set to be published anonymously: once it's public it isn't tied to your account, and you can't delete it.")
    return res


def ask_to_publish(site: str, tok: str, results: list[dict], say=print) -> None:
    """At the keyboard, once drafts are saved: offer to publish them now, so nobody has
    to open each one on the site. Only a typed yes publishes. Anything else leaves them
    as drafts."""
    drafts = [r for r in results if r.get("uploaded") and not r.get("url")]
    if not drafts:
        return
    one, anon = len(drafts) == 1, [r for r in drafts if r.get("anonymous")]
    q = (f"Publish {'it' if one else f'these {len(drafts)}'} now? {'It becomes' if one else 'They become'} public domain, "
         "and copies people download can't be pulled back. ")
    if anon:
        q += (("It goes" if one else "They go" if len(anon) == len(drafts) else f"{len(anon)} of them go{'es' if len(anon) == 1 else ''}")
              + f" up anonymously, so you can't delete {'it' if len(anon) == 1 else 'them'} later. ")
    if _ask(q + f"Type yes to publish, or press enter to keep {'it as a private draft' if one else 'them as private drafts'}: "
            ).lower() != "yes":
        return
    for r in drafts:
        try:
            r.update(published=True, url=publish_draft(site, tok, r["id"], bool(r.get("anonymous")))["url"])
        except SiteError as e:
            r["not_published"] = str(e)
            say(f"Not published: draft {r['id']}: {e}")
            if e.status == 429:  # the rest would get the same answer
                break
            continue
        say(f"Published: {r['url']}")


def after_words(results: list[dict]) -> str:
    """What to say once uploads are done: thanks, what is public now, and what is still a draft."""
    done = [r for r in results if r.get("uploaded")]
    if not done:
        return ""
    pub, drafts = [r for r in done if r.get("url")], [str(r["id"]) for r in done if not r.get("url")]
    out = [thanks(results)]
    if pub and drafts:  # when all of them were published, each "Published:" line has said so
        out.append(f"{len(pub)} {'is' if len(pub) == 1 else 'are'} public now.")
    if drafts:
        one = len(drafts) == 1
        lead = (("It is a private draft" if one else "They are private drafts") + " for now") if not pub else \
            f"{len(drafts)} {'is still a private draft' if one else 'are still private drafts'}"
        out.append(f"{lead}. Publish {'it from its link' if one else 'them from their links'}, or with "
                   f"`commontraces publish {' '.join(drafts[:3])}{' ...' if len(drafts) > 3 else ''}`. "
                   f"A draft that isn't published is deleted after {DRAFT_DAYS} days.")
    return "\n".join(out)


def checking():
    """A note on how far a long list has got, on a terminal only: (show, clear)."""
    if not sys.stderr.isatty():
        return None, lambda: None
    seen = [0]

    def show(n):
        seen[0] = n
        if n > 3:
            sys.stderr.write(f"\r  reading sessions: {n}")
            sys.stderr.flush()

    def clear():
        if seen[0] > 3:
            sys.stderr.write("\r" + " " * 60 + "\r")
            sys.stderr.flush()
    return show, clear


def expand_targets(targets: list[str]) -> list[str]:
    """`3-8` means sessions 3 to 8 from the list, unless a file is called that."""
    out = []
    for t in targets:
        m = re.fullmatch(r"(\d+)-(\d+)", t)
        if not m or os.path.exists(t):
            out.append(t)
            continue
        a, b = int(m.group(1)), int(m.group(2))
        if a > b:
            raise SystemExit(f"{t} isn't a range: put the smaller number first, like {b}-{a}.")
        out += [str(n) for n in range(a, b + 1)]
    return out


def rows_for(targets: list[str], include_sub: bool = False) -> list[dict]:
    """List rows for sessions you named, so several of them can be shown before they're uploaded."""
    cache = load_cache()
    known = {p: (h, t) for h, p, _, t in discover(True, with_time=True)}
    rows = []
    for t in targets:
        path = resolve(t, include_sub)
        info = session_info(path, read=True, cache=cache)
        try:
            when = os.stat(path.partition("#")[0] if not os.path.exists(path) else path).st_mtime
        except OSError:
            raise SystemExit(f"There's no file {path}.") from None
        harness, when = known.get(path) or ("file", when)
        rows.append({"n": int(t) if t.isdigit() else None, "harness": harness, "path": path, "folder": info.get("folder"),
                     "first": info.get("first", ""), "messages": info.get("messages"), "modified": when,
                     "too_big": (info.get("cleaned_bytes") or 0) > MAX_TEXT})
    save_cache(cache)
    return rows


def _name(r: dict) -> str:
    return str(r["n"]) if r.get("n") else os.path.basename(r["path"])


def _and(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def upload_batch(site: str, tok: str, rows: list[dict], *, interactive: bool, yes: bool = False, force: bool = False,
                 anonymous: bool = False, title: str | None = None, notes: str = "", outcome: str = "unsure",
                 model: bool | None = None, say=print, publish: bool = False) -> list[dict]:
    """Upload several sessions as private drafts, and with publish make each one public
    right after. At the keyboard it shows them and asks once, titles each one with its
    first message, and once the drafts are saved offers to publish them. Sessions over
    the size limit are left out. Returns one result for each row."""
    asks = interactive and not yes
    if interactive and model is None:
        offer_model()
    cache, (show, clear) = load_cache(), checking() if interactive else (None, lambda: None)
    for i, r in enumerate(rows, 1):  # rows from the TUI may not have been read yet
        if r.get("messages") is None:
            if show:
                show(i)
            info = session_info(r["path"], read=True, cache=cache)
            r.update(first=info.get("first", ""), messages=info.get("messages"),
                     too_big=(info.get("cleaned_bytes") or 0) > MAX_TEXT)
    clear()
    save_cache(cache)
    skip = {}
    for r in rows:
        if r.get("too_big"):
            skip[r["path"]] = f"it's over {MAX_TEXT // 2 ** 20} MB of text once cleaned, which is more than the site takes"
    todo = [r for r in rows if r["path"] not in skip]
    if interactive:
        print_sessions(rows)
        print()
        big = [_name(r) for r in rows if r.get("too_big")]
        if big:
            print(f"Leaving out {_and(big)}: over {MAX_TEXT // 2 ** 20} MB of text once cleaned.")
        if not todo:
            print("Nothing left to upload.")
            return [{"source": r["path"], "uploaded": False, "stopped": skip[r["path"]]} for r in rows]
        if not yes:
            what = "this one as a private draft" if len(todo) == 1 else f"these {len(todo)} as private drafts"
            if anonymous:
                what += ", set to be published anonymously"
            if _ask(f"Upload {what}? [Y/n] ", "y").lower() not in ("y", "yes"):
                print("Nothing uploaded.")
                return [{"source": r["path"], "uploaded": False, "stopped": skip.get(r["path"], "you said no")} for r in rows]
        yes = True
    results, full, untried = [], None, 0
    for r in rows:
        if r["path"] in skip or full:
            res = {"source": r["path"], "uploaded": False, "stopped": skip.get(r["path"]) or f"not tried: {full}"}
            untried += r["path"] not in skip
            results.append(res)
            continue
        else:
            try:
                # A row from the review screen names the copy that was cleaned there, and the title it was given.
                res = upload_one(site, tok, r.get("cleaned") or r["path"], title=r.get("title") or title, notes=notes,
                                 outcome=outcome, yes=yes, force=force, model=model, include_sub=True, interactive=False,
                                 out=lambda *_: None, anonymous=anonymous, publish=publish)
            except SiteError as e:
                res = {"source": r["path"], "uploaded": False, "stopped": str(e), "status": e.status}
                if e.status == 429:  # the site's hourly limit: the rest would only get the same answer
                    full = str(e)
            except (ValueError, OSError, SystemExit) as e:  # one bad session doesn't stop the rest
                res = {"source": r["path"], "uploaded": False, "stopped": str(e)}
        results.append(res)
        say(f"{_name(r):>4}  " + (f"published  {res['url']}  {res['title'][:50]}" if res.get("url")
                                 else f"draft {res['id']}  {res['review_url']}  {res['title'][:50]}"
                                 + (f"  (not published: {res['not_published']})" if res.get("not_published") else "")
                                 if res.get("uploaded") else f"not uploaded: {res['stopped']}"))
    if full:
        say(f"\nThe site stopped taking uploads for now, with {untried} still to go. Run the same command again "
            "later: it skips what's already there.")
    if asks:
        ask_to_publish(site, tok, results, say)
    if any(x.get("uploaded") for x in results):
        say("\n" + after_words(results))
    return results


# ---------------------------------------------------------------------------
# TUI: `commontraces` on its own. A list of sessions, and a short list of things
# to do with it, all named at the foot of the screen: move, change page, select
# a session, select the page, select them all, review and publish, quit.
# ---------------------------------------------------------------------------
TUI_TITLE = "commontraces: choose the sessions to share, then press enter"
TUI_ABOUT = "Nothing leaves this machine until you've reviewed it on the next screen."
TUI_NONE = "Nothing is selected yet. Press space on a session, p for this page, or a for all of them."


def tui_keys(rows: list[dict], st: dict, body: int, utf: bool = True) -> list[tuple[str, str]]:
    """The foot of the list: every key there is, and what it does as things stand."""
    page = tui_page(rows, st, body)
    paths, picked = {r["path"] for r in rows}, st["picked"]
    on_page = bool(page) and all(r["path"] in picked for r in page)
    on_all = bool(rows) and paths <= picked
    n = len(picked & paths)
    return [("↑ ↓" if utf else "up/down", "move"), ("← →" if utf else "left/right", "page"), ("space", "select"),
            ("p", f"{'unselect' if on_page else 'select'} page ({len(page)})"),
            ("a", f"{'unselect' if on_all else 'select'} all ({len(rows)})"),
            ("enter", f"review and upload ({n})" if n else "review and upload"), ("q", "quit")]


def tui_page(rows: list[dict], st: dict, body: int) -> list[dict]:
    """The rows on the page the cursor is on. Pages are fixed, so "this page" stays put as you move."""
    top = st["cur"] // max(1, body) * max(1, body)
    return rows[top:top + max(1, body)]


def tui_key(key: str, rows: list[dict], st: dict, body: int) -> str | None:
    """One key on the list. st is {"cur": the row the cursor is on, "picked": paths, "msg": a
    line to show}. Returns "upload" or "quit" when the list is done with, and None otherwise."""
    st["msg"] = ""
    body, last = max(1, body), max(0, len(rows) - 1)
    paths = {r["path"] for r in rows}
    if key == "q":
        return "quit"
    if key in ("up", "down"):
        st["cur"] = max(0, min(last, st["cur"] + (1 if key == "down" else -1)))
    elif key in ("left", "right"):
        to = st["cur"] + (body if key == "right" else -body)
        if key == "right" and to > last:  # on to the last page, or stay on it
            to = last if st["cur"] // body < last // body else st["cur"]
        st["cur"] = max(0, to)
    elif key == "space" and rows:
        st["picked"] ^= {rows[st["cur"]]["path"]}
        st["cur"] = min(last, st["cur"] + 1)
    elif key == "p" and rows:
        page = {r["path"] for r in tui_page(rows, st, body)}
        st["picked"] = st["picked"] - page if page <= st["picked"] else st["picked"] | page
    elif key == "a" and rows:
        st["picked"] = st["picked"] - paths if paths <= st["picked"] else st["picked"] | paths
    elif key == "enter":
        if st["picked"] & paths:
            return "upload"
        st["msg"] = TUI_NONE
    return None


def _wrap(pairs: list[tuple[str, str]], width: int) -> list[list[tuple[str, str]]]:
    """Lay (key, what it does) pairs out in lines, three spaces apart, so no pair is cut in two."""
    lines, cur, used = [], [], 0
    for key, what in pairs:
        need = len(key) + 1 + len(what)
        if cur and used + 3 + need > width:
            lines.append(cur)
            cur, used = [], 0
        used += (3 if cur else 0) + need
        cur.append((key, what))
    return lines + [cur]


# The review: what you selected, in a table, while each one is cleaned on this machine.
# A bar on every row shows how far its cleaning is. Then two ways on: upload the cleaned
# copies as private drafts, or write a list of them for your agent to check first.
REVIEW_TITLE = "Review before anything is uploaded"
REVIEW_ABOUT = "Cleaned on this machine. Publish from here, or save private drafts to read on the site first."
REVIEW_NO_MODEL = "The privacy model isn't installed, so names and addresses won't be replaced."
REVIEW_BUSY = "Still cleaning. Wait for every row to finish."
REVIEW_NO_ENTER = "Press p to publish, d to save private drafts, or e to export a list for your agent."
REVIEW_NONE = "Nothing to publish, save or export."


def review_confirm(n: int) -> str:
    """What the review asks before it publishes: this is the step that can't be taken back."""
    return (f"Publish {'this session' if n == 1 else f'these {n} sessions'}? {'It becomes' if n == 1 else 'They become'} "
            "public domain, and copies people download can't be pulled back. Press y to publish.")
TITLE_SHORT = "Use at least 4 characters."


def _utf() -> bool:
    import locale
    return "utf" in (locale.getpreferredencoding(False) or "").lower()


def bar(frac: float, width: int, utf: bool = True) -> str:
    """A progress bar `width` cells wide."""
    full = int(round(max(0.0, min(1.0, frac)) * width))
    return ("█" * full + "░" * (width - full)) if utf else ("#" * full + "-" * (width - full))


def review_items(rows: list[dict], kept: dict) -> list[dict]:
    """One entry for each session you selected: its row from the list, the title it will get,
    how far its cleaning is, and what the cleaning found. A session cleaned earlier in this
    run, and not changed since, is taken as it was."""
    items = []
    for r in rows:
        try:
            key = (r["path"], os.stat(r["path"].partition("#")[0] if not os.path.exists(r["path"]) else r["path"]).st_mtime)
        except OSError:
            key = (r["path"], None)
        items.append(kept.get(key) or {"row": r, "key": key, "title": "", "state": "waiting", "frac": 0.0, "res": None,
                                       "why": None, "error": None, "out": False})
        items[-1]["row"] = r
    return items


def clean_items(items: list[dict], include_sub: bool, stop, kept: dict) -> None:
    """Clean each entry in turn, keeping its `frac` current for whoever is drawing. Runs
    beside the screen; `stop` (a threading.Event) ends it between two steps of the model."""
    global PROGRESS_TO
    for it in items:
        if stop.is_set():
            return
        if it["state"] in ("done", "failed"):
            continue
        it.update(state="cleaning", frac=0.0)

        def progress(done, total, it=it):
            if stop.is_set():
                raise Stopped()
            it["frac"] = done / max(1, total)
        PROGRESS_TO = progress
        try:
            res = prepare(it["row"]["path"], None, include_sub)
        except Stopped:
            it.update(state="waiting", frac=0.0)
            return
        except (SystemExit, Exception) as e:  # one session that can't be read doesn't stop the rest
            it.update(state="failed", error=str(e) or type(e).__name__)
            continue
        finally:
            PROGRESS_TO = None
        it.update(state="done", frac=1.0, res=res, why=refusal(res), title=it["title"] or res["suggested_title"])
        kept[it["key"]] = it


def review_ready(items: list[dict]) -> list[dict]:
    """The entries that would go up now: cleaned, nothing against them, and not left out by you."""
    return [it for it in items if it["state"] == "done" and not it["why"] and not it["out"]]


def review_count(items: list[dict]) -> int:
    """How many entries are set to go up: the ones you haven't left out and nothing has ruled
    out. While some are still being cleaned it counts those too, so it only ever goes down."""
    return len([it for it in items if not it["out"] and not it["why"] and it["state"] != "failed"])


def review_keys(items: list[dict], st: dict, utf: bool = True) -> list[tuple[str, str]]:
    """The foot of the review: every key there is, and what it does as things stand."""
    if st.get("edit") is not None:
        return [("enter", "save"), ("esc", "cancel")]
    cur = items[st["cur"]] if items else None
    n = review_count(items)
    if st.get("confirm"):
        return [("y", f"publish ({n})"), ("any other key", "go back")]
    return [("↑ ↓" if utf else "up/down", "move"), ("space", "put back" if cur and cur["out"] else "leave out"), ("r", "rename"),
            ("p", f"publish ({n})"), ("d", f"save as drafts ({n})"), ("e", f"export for your agent ({n})"), ("q", "back")]


def review_key(key: str, items: list[dict], st: dict) -> str | None:
    """One key on the review. st is {"cur": the row the cursor is on, "msg": a line to show,
    "edit": the title being typed, or None, "confirm": whether p was pressed and the
    review is waiting for a y}. Returns "publish", "drafts", "export" or "back" when
    the review is done with, and None otherwise."""
    st["msg"] = ""
    if not items:
        return "back"
    it = items[st["cur"]]
    if st.get("confirm"):  # p was pressed: only y publishes, and any other key goes back
        st["confirm"] = False
        return "publish" if key == "y" and review_ready(items) else None
    if st.get("edit") is not None:  # typing a title: every key is text, but for these
        if key == "esc":
            st["edit"] = None
        elif key == "enter":
            if len(st["edit"].strip()) < 4:
                st["msg"] = TITLE_SHORT
            else:
                it["title"], st["edit"] = st["edit"].strip()[:120], None
        elif key == "backspace":
            st["edit"] = st["edit"][:-1]
        elif key == "clear":
            st["edit"] = ""
        elif len(key) == 1 and key.isprintable():
            st["edit"] = (st["edit"] + key)[:120]
        return None
    busy = any(x["state"] in ("waiting", "cleaning") for x in items)
    if key in ("q", "esc"):
        return "back"
    if key in ("up", "down"):
        st["cur"] = max(0, min(len(items) - 1, st["cur"] + (1 if key == "down" else -1)))
    elif key == "space":
        if it["why"] or it["state"] == "failed":
            st["msg"] = "Can't include it: " + (it["why"] or it["error"] or "")
        else:
            it["out"] = not it["out"]
    elif key == "r":
        st["edit"] = it["title"] or (it["row"].get("first") or "")[:80]
    elif key in ("p", "d", "e"):
        if busy:
            st["msg"] = REVIEW_BUSY
        elif not review_ready(items):
            st["msg"] = REVIEW_NONE
        elif key == "p":  # the one step that can't be taken back: ask once more
            st["confirm"], st["msg"] = True, review_confirm(len(review_ready(items)))
        else:
            return "drafts" if key == "d" else "export"
    elif key == "enter":  # enter got you here; a second one by habit shouldn't send anything
        st["msg"] = REVIEW_BUSY if busy else REVIEW_NO_ENTER
    return None


def _many(n: int, kind: str) -> str:
    """A count of one kind of replaced value: `1 address`, `2 emails`, `3 API keys`."""
    w = " ".join(x.upper() if x in ("ip", "url", "api", "aws", "ssh", "jwt", "id") else x for x in kind.replace("_", " ").split())
    if n != 1:
        w = (w[:-6] + "people" if w.endswith("person") else w + "es" if w.endswith(("s", "x"))
             else w[:-1] + "ies" if re.search(r"[^aeiou]y$", w) else w + "s")
    return f"{n} {w}"


def replaced_words(res: dict) -> str:
    """What the cleaning replaced in one session, in a line."""
    by, mo, gl = res["replaced"], res.get("model") or {}, res.get("gitleaks") or {}
    kinds = ", ".join(_many(v, k) for k, v in sorted(by.items()))
    no_scan = " gitleaks didn't run, so only the cli's own patterns looked for secrets." if gl and not gl.get("ran") else ""
    if not mo.get("ran"):
        return ((f"Replaced: {kinds}." if kinds else "Nothing was replaced.")
                + " The local model didn't run, so names and addresses weren't checked." + no_scan)
    # `replaced` counts everything, by kind; the model's share is the values the rules had missed
    n = mo.get("replaced") or 0
    said = (f"Replaced: {kinds}" + (f" ({n} by the local model)." if n else ".")) if kinds \
        else "Neither the rules nor the local model replaced anything."
    if mo.get("unsure"):
        n = len(mo["unsure"])
        said += f" The model left in {n} value{'' if n == 1 else 's'} it wasn't sure of: the review file lists {'it' if n == 1 else 'them'}."
    return said + no_scan


def review_detail(it: dict) -> list[str]:
    """What the review says under the table about the entry the cursor is on."""
    r, res = it["row"], it["res"]
    lines = [f"Session {_name(r)}, from {r['harness']} in {short_dir(r.get('folder'))}."]
    if it["state"] == "failed":
        return lines + [f"It couldn't be cleaned: {it['error']}"]
    if not res:
        return lines + ["Waiting to be cleaned." if it["state"] == "waiting" else "Being cleaned now."]
    lines.append(replaced_words(res))
    if it["why"]:
        lines.append("It can't go up: " + it["why"] + ".")
    else:
        lines.append(("You left it out. " if it["out"] else "") + "The cleaned copy: " + short_dir(res["path"]))
    return lines


def _put(scr, y: int, x: int, text: str, attr: int = 0) -> None:
    """Write on the screen, cut to what fits, and never past its edges."""
    h, w = scr.getmaxyx()
    if 0 <= y < h and 0 <= x < w - 1 and text:
        try:
            scr.addnstr(y, x, text, w - 1 - x, attr)
        except Exception:  # curses.error: the last cell of the screen
            pass


def _foot(scr, lines: list[list[tuple[str, str]]]) -> None:
    """The keys at the foot of a screen: each key in bold, then what it does."""
    import curses
    h, _w = scr.getmaxyx()
    for k, line in enumerate(lines):
        y, x = h - len(lines) + k, 1
        for key, what in line:
            _put(scr, y, x, key, curses.A_BOLD)
            _put(scr, y, x + len(key) + 1, what)
            x += len(key) + len(what) + 4


def review_screen(scr, items: list[dict], include_sub: bool, kept: dict) -> str:
    """Show the review until a key ends it. Returns "publish", "drafts", "export" or "back"."""
    import curses
    import threading
    stop = threading.Event()
    worker = threading.Thread(target=clean_items, args=(items, include_sub, stop, kept), daemon=True)
    worker.start()
    st, utf = {"cur": 0, "msg": "", "edit": None, "confirm": False}, _utf()
    try:
        no_model = not model_ready()
    except Exception:
        no_model = True
    special = {curses.KEY_UP: "up", curses.KEY_DOWN: "down", curses.KEY_ENTER: "enter", curses.KEY_BACKSPACE: "backspace"}
    scr.timeout(120)  # the bars move while nothing is pressed
    try:
        while True:
            h, w = scr.getmaxyx()
            st["cur"] = max(0, min(st["cur"], len(items) - 1))
            foot = _wrap(review_keys(items, st, utf), max(20, w - 2))
            detail = [part for line in review_detail(items[st["cur"]]) for part in textwrap.wrap(line, max(20, w - 3)) or [""]][:7] \
                if h >= 16 else []
            body = max(1, h - 4 - (len(detail) + 1 if detail else 0) - 2 - len(foot) - (1 if h >= 16 else 0))
            top = st["cur"] // body * body
            cells = 12 if w >= 90 else 6
            wide = max(12, w - cells - 34)  # what the other columns leave of the line, for the title
            scr.erase()
            _put(scr, 0, 1, REVIEW_TITLE, curses.A_BOLD)
            _put(scr, 1, 1, REVIEW_ABOUT, curses.A_DIM)
            if no_model:
                _put(scr, 2, 1, REVIEW_NO_MODEL, curses.A_BOLD)
            _put(scr, 3, 1, f"{'':3s} {'#':>4s}  {'title':{wide}s} {'replaced':>8s}  cleaning", curses.A_DIM)
            for k, it in enumerate(items[top:top + body]):
                y, r, res = 4 + k, it["row"], it["res"]
                on = top + k == st["cur"]
                attr = curses.A_REVERSE if on else (curses.A_DIM if it["out"] or it["why"] or it["state"] == "failed" else 0)
                goes = it["state"] == "done" and not it["why"] and not it["out"]
                mark = "[x]" if goes else "[ ]" if it["state"] in ("done", "failed") else "   "
                title = st["edit"] if on and st["edit"] is not None else (it["title"] or (r.get("first") or ""))
                if len(title) > wide:
                    title = title[:wide - 1] + ("…" if utf else ">")
                n = sum(res["replaced"].values()) if res else ""
                state = {"waiting": "waiting", "done": "done", "failed": "failed"}.get(it["state"]) or \
                    (f"{int(it['frac'] * 100):3d}%" if it["frac"] else "reading")
                _put(scr, y, 1, f"{mark} {_name(r):>4s}  {title:{wide}s} {n!s:>8s}  {bar(it['frac'], cells, utf)} {state:7s}", attr)
            y = 4 + min(body, len(items)) + 1
            for line in detail:
                _put(scr, y, 1, line, curses.A_DIM if line.startswith("Session") else 0)
                y += 1
            # one line above the keys: the title being typed, something to tell you, or where things stand
            y = h - len(foot) - (2 if h >= 16 else 1)
            cleaned = sum(1 for x in items if x["state"] in ("done", "failed"))
            if st["edit"] is not None:
                _put(scr, y, 1, "Title: ", curses.A_BOLD)
                _put(scr, y, 8, st["edit"][-(max(8, w - 12)):] + ("▏" if utf else "_"))
            elif st["msg"]:
                _put(scr, y, 1, st["msg"], curses.A_BOLD)
            elif cleaned < len(items):
                _put(scr, y, 1, f"Cleaning {min(cleaned + 1, len(items))} of {len(items)}")
            else:
                ready, out = len(review_ready(items)), len(items) - len(review_ready(items))
                _put(scr, y, 1, f"{ready} ready to go" + (f", {out} left out" if out else ""))
            if st["msg"] and st["edit"] is not None:
                _put(scr, y - 1, 1, st["msg"], curses.A_BOLD)
            _foot(scr, foot)
            scr.refresh()
            try:
                ch = scr.get_wch()
            except curses.error:
                continue  # nothing pressed
            if isinstance(ch, str):
                key = {"\n": "enter", "\r": "enter", "\x1b": "esc", "\x7f": "backspace", "\b": "backspace", "\x15": "clear"}.get(ch)
                if key is None:
                    key = ch if st["edit"] is not None else {" ": "space", "k": "up", "j": "down"}.get(ch, ch.lower())
            else:
                key = special.get(ch, "")
            done = review_key(key, items, st) if key else None
            if done:
                return done
    finally:
        stop.set()
        worker.join(3)


def agent_check_prompt(site: str, listed: str) -> str:
    """What to paste into an agent so it checks the sessions the review cleaned, and publishes the ones that pass."""
    host = site[len("https://"):] if site.startswith("https://") else site
    return (f"Check the coding-agent sessions listed in {listed} for anything personal, confidential or otherwise sensitive, "
            f"using the installed commontraces CLI. Read {host}/skill.md first. Publish the ones with no issues on {host}, "
            "and tell me about the rest.")


def export_for_agent(site: str, items: list[dict], say=print) -> str:
    """Write the list of cleaned sessions for an agent to check, and say what to paste into
    it. Returns the list's path. Nothing is uploaded."""
    import shlex
    ready = review_ready(items)
    one = len(ready) == 1
    lines = ["# Sessions to check before they are shared on " + site, "",
             f"`commontraces` cleaned {'this one' if one else f'these {len(ready)}'} on this machine on {time.strftime('%Y-%m-%d')}. "
             f"{'It has not' if one else 'None has'} been uploaded.",
             f"The user picked {'it and asked for it' if one else 'them and asked for them'} to be published. For each one, follow step 4 of",
             "skill.md: read the cleaned copy and the review file beside it, and take out anything private that's left. Publish it",
             "with the command given here once nothing private is left in it. If you can't be sure of that, leave it out and tell",
             "the user why.", ""]
    for i, it in enumerate(ready, 1):
        res = it["res"]
        lines += [f"## {i}. {it['title']}", "",
                  f"- cleaned copy: {res['path']}"] + ([f"- review file: {res['review']}"] if res.get("review") else []) + \
                 ([f"- pictures: {res['image_dir']}"] if res.get("image_dir") else []) + \
                 ["- " + replaced_words(res)[:1].lower() + replaced_words(res)[1:],
                  f"- publish: commontraces upload {shlex.quote(res['path'])} --publish --yes --json "
                  f"--title {shlex.quote(it['title'])}", ""]
    dest = str(cache_dir() / f"to-check-{time.strftime('%Y%m%d-%H%M%S')}.md")
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    one = len(ready) == 1
    say(f"\nNothing was uploaded. The {'session' if one else f'{len(ready)} sessions'} you reviewed "
        f"{'is' if one else 'are'} listed in {dest}")
    say("Paste this into Claude Code, Codex, Pi, or any other agent:\n")
    say(agent_check_prompt(site, dest))
    return dest


def tui(site: str, include_sub: bool = False) -> int:
    try:
        import curses
    except ImportError:  # Windows without the windows-curses package
        return tui_plain(site, include_sub)
    st = {"cur": 0, "picked": set(), "msg": ""}
    rows = sessions(include_sub, limit=300, read=False)
    cache = load_cache()

    def main(scr):
        curses.curs_set(0)
        curses.use_default_colors()
        utf = _utf()
        names = {curses.KEY_UP: "up", ord("k"): "up", curses.KEY_DOWN: "down", ord("j"): "down",
                 curses.KEY_LEFT: "left", curses.KEY_PPAGE: "left", curses.KEY_RIGHT: "right", curses.KEY_NPAGE: "right",
                 ord(" "): "space", ord("p"): "p", ord("a"): "a", 10: "enter", 13: "enter", curses.KEY_ENTER: "enter",
                 ord("q"): "q", 27: "q"}
        while True:
            h, w = scr.getmaxyx()
            st["cur"] = max(0, min(st["cur"], len(rows) - 1))
            # The foot is laid out first, and the list gets the lines that are left: four lines of
            # heading above it, then a gap, the count, a gap and the keys below it.
            gaps = 3 if h >= 16 else 1
            body = max(1, h - 4 - gaps - 2)
            for _ in range(2):  # the counts in the foot depend on the page, and the page on the foot
                foot = _wrap(tui_keys(rows, st, body, utf), max(20, w - 2))
                body = max(1, h - 4 - gaps - len(foot))
            top = st["cur"] // body * body
            pending = [r for r in rows[top:top + body] if r.get("messages") is None]  # not read yet: no first message
            scr.erase()
            scr.addnstr(0, 1, TUI_TITLE, w - 2, curses.A_BOLD)
            scr.addnstr(1, 1, TUI_ABOUT, w - 2, curses.A_DIM)
            if rows:
                scr.addnstr(3, 1, f"{'':3s} {'#':>4s} {'age':>4s}  {'agent':12s}  {'folder':24s} first message", w - 2, curses.A_DIM)
            for k, r in enumerate(rows[top:top + body]):
                y, i = 4 + k, top + k
                if y >= h:
                    break
                mark = "[x]" if r["path"] in st["picked"] else "[ ]"
                attr = curses.A_REVERSE if i == st["cur"] else 0
                first = ("…" if utf else "...") if r.get("messages") is None else \
                    (TOO_BIG_MARK if r.get("too_big") else "") + (r.get("first") or "")
                scr.addnstr(y, 1, f"{mark} {r['n']:4d} {_age(r['modified']):>4s}  {r['harness'][:12]:12s}  "
                                  f"{short_dir(r['folder'])[:24]:24s} {first}", w - 2, attr)
            if not rows:
                scr.addnstr(3, 1, "No sessions found on this machine. Press q to quit.", w - 2)
            y = h - len(foot) - (2 if gaps == 3 else 1)
            if y > 3:
                n, pages = len(st["picked"] & {r["path"] for r in rows}), max(1, -(-len(rows) // body))
                left = st["msg"] or (f"{n} of {len(rows)} selected" if rows else "")
                scr.addnstr(y, 1, left, w - 2, curses.A_BOLD if st["msg"] else 0)
                right = f"page {st['cur'] // body + 1} of {pages}"
                if rows and not st["msg"] and len(left) + len(right) + 4 < w:
                    scr.addnstr(y, w - 1 - len(right), right, len(right), curses.A_DIM)
            _foot(scr, foot)
            scr.refresh()
            if pending:  # look at the rows on screen one at a time between key presses, so the list shows at once
                scr.timeout(0)
                ch = scr.getch()
                if ch == -1:
                    r = pending[0]
                    info = session_info(r["path"], read=True, cache=cache)
                    r.update(first=info.get("first", ""), messages=info.get("messages") or 0,
                             too_big=(info.get("cleaned_bytes") or 0) > MAX_TEXT)
                    if len(pending) == 1:
                        save_cache(cache)
                    continue
            else:
                scr.timeout(-1)
                ch = scr.getch()
            done = tui_key(names.get(ch, ""), rows, st, body) if ch in names else None
            if done:
                return done

    kept = {}  # what this run has cleaned, so going back to the list and on again doesn't clean it twice
    while True:
        if curses.wrapper(main) == "quit":
            return 0
        picked = [r for r in rows if r["path"] in st["picked"]]
        offer_model()  # the first time: puts the privacy model in, which the cleaning then uses
        items = review_items(picked, kept)
        what = curses.wrapper(review_screen, items, include_sub, kept)
        if what == "back":
            continue  # to the list, with the same sessions still selected
        try:
            if what == "export":
                export_for_agent(site, items)
            else:
                tok = need_token(site, None)
                print()
                upload_batch(site, tok, [dict(it["row"], cleaned=it["res"]["path"], title=it["title"])
                                         for it in review_ready(items)],
                             interactive=False, yes=True, publish=what == "publish")
        except (SiteError, SystemExit, ValueError, OSError) as e:
            print(f"Not uploaded: {e}")
        st["picked"].clear()
        _ask("\nPress enter to go back to the list.")
        rows = sessions(include_sub, limit=300, read=False)


def tui_plain(site: str, include_sub: bool = False) -> int:
    """For terminals without curses: a numbered list and one question."""
    rows = sessions(include_sub, limit=20)
    if not rows:
        print("No sessions found. Pass a file: commontraces upload path/to/session.jsonl")
        return 1
    print_sessions(rows)
    a = _ask("\nWhich sessions do you want to review and upload? Type their numbers, like 1 3-5, or press enter to quit: ")
    nums = [x for x in expand_targets(a.replace(",", " ").split()) if x.isdigit()]
    if not nums:
        return 0
    tok = need_token(site, None)
    try:
        print("\nReview what you chose. Nothing has been uploaded yet.\n")
        upload_batch(site, tok, [r for r in rows if str(r["n"]) in nums], interactive=True)
    except (SiteError, SystemExit, ValueError, OSError) as e:
        print(f"Not uploaded: {e}")
    return 0


# ---------------------------------------------------------------------------
# Reminder: `commontraces remind` is run by an agent's session-start hook and
# prints one line when there are finished sessions to share. It is off until
# `remind on` adds the hook to the agents on this machine,
# and `remind off` takes it out. It only tells you: it uploads nothing.
#
# It is built to stay out of the way. At most one line a day, and less often
# each time a line is ignored. A session is mentioned once. It only counts
# sessions long enough to be worth a line: no model is loaded and the network is
# never asked. It answers in a fraction of a second, and if anything goes wrong
# it prints nothing. Sessions it has no time to read are read after it has
# answered, for the next line to count.
# ---------------------------------------------------------------------------
REMIND_QUIET = 3600            # a session that changed more recently than this may still be going
REMIND_WINDOW = 14 * 86400     # older sessions aren't news
REMIND_TURNS = 3               # things you asked for in the session: fewer isn't worth a line
REMIND_WAIT = (1, 3, 7, 30)    # days until the next line: one step further each time a line is ignored
REMIND_NOW = (0.3, 1 << 20)    # in the hook: seconds for the whole look, and the biggest file to start reading
REMIND_LATER = (20, 32 << 20)  # after the hook has answered: seconds for reading, and the biggest file
REMIND_AGENTS = {"claude-code": "Claude Code", "codex": "Codex", "antigravity": "Antigravity"}


def _remind_file() -> pathlib.Path:
    return cache_dir() / "remind.json"


def _remind_load() -> dict:
    """What the reminder remembers: when the next line may show (next), when the last one
    did (said), how many went unanswered (ignored), the sessions it has mentioned (told)
    and seen uploaded (uploaded), and what it found in the ones it read (seen)."""
    try:
        st = json.loads(_remind_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        st = {}
    st = st if isinstance(st, dict) else {}
    for k in ("told", "uploaded", "seen"):
        if not isinstance(st.get(k), dict):
            st[k] = {}
    for k in ("next", "said", "ignored"):
        if not isinstance(st.get(k), (int, float)):
            st[k] = 0
    return st


def _remind_lock(wait: bool, name: str = "remind.lock"):
    """So that two agents starting at the same moment don't both speak. Returns something
    to close, or None when another run holds the lock and wait is False. Windows has no
    such lock, and goes without."""
    try:
        import fcntl
    except ImportError:
        return open(os.devnull)
    f = open(cache_dir() / name, "a")
    try:
        fcntl.flock(f, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


def _put_json(path: str, doc, indent=None) -> None:
    """Write a JSON file in one step, so nothing ever reads half of it. A file that was
    there keeps its permissions, and a link to a file elsewhere stays a link."""
    path = os.path.realpath(path)
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        mode = 0o600
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=indent, ensure_ascii=False)
            if indent:
                f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def remind_uploaded(source: str) -> None:
    """Called after an upload: that session isn't brought up again, and the lines go
    back to at most one a day."""
    import time
    try:
        lock = _remind_lock(True)
        try:
            st = _remind_load()
            key = source if "#" in source and not os.path.exists(source) else os.path.abspath(source)  # as discover names it
            st["uploaded"][key] = time.time()
            st["ignored"] = 0
            if st["said"]:
                st["next"] = min(st["next"], st["said"] + REMIND_WAIT[0] * 86400)
            _put_json(str(_remind_file()), st)
        finally:
            lock.close()
    except Exception:  # the upload went through: the reminder's notes mustn't turn that into an error
        pass


def _remind_rate(path: str, cfg: dict, read: bool = True) -> dict:
    """What the reminder keeps about one session: its stamp and folder and, when the
    folder is one you share from, ok. ok is True when the session is worth a line, False
    when it isn't, and None when it hasn't been read: it is too big to read unasked
    (read is False). This never raises."""
    out = {"stamp": "", "folder": None, "ok": False}
    try:
        base = session_info(path, read=False)
        out.update(stamp=base["stamp"], folder=base["folder"])
        if not folder_allowed(out["folder"], cfg):
            del out["ok"]  # not read any further. Read if you share from that folder later
            return out
        if not read:
            out["ok"] = None
            return out
        out["ok"] = _remind_fits(session_info(path, read=True))
    except Exception:  # a session this can't read isn't worth a line, or a second look
        out["ok"] = False
    return out


def _turns(text: str) -> int:
    """How many things the person asked for in a converted trace. session_info keeps it."""
    n = 0
    for row in text.splitlines():
        if '"role": "user"' in row:  # few lines have it, so few are parsed
            try:
                n += json.loads(row)["message"]["role"] == "user"
            except (ValueError, KeyError, TypeError):
                pass
    return n


def _remind_fits(info: dict) -> bool:
    """Long enough to be worth a line, and small enough for the site to take."""
    return (info.get("turns") or 0) >= REMIND_TURNS and 0 < (info.get("cleaned_bytes") or 0) <= MAX_UPLOAD


def _remind_stamp(path: str, size: int, mtime: float) -> str:
    """What session_info stamps a session with: a file's own size and time, or its database's."""
    if "#" in path and not os.path.exists(path):
        try:
            st = os.stat(path.partition("#")[0])
        except OSError:
            return ""
        size, mtime = st.st_size, st.st_mtime
    return f"{CACHE_VERSION}:{size}:{int(mtime)}"


def remind_words(n: int) -> str:
    what, them = ("1 finished session", "it") if n == 1 else (f"{n} finished sessions", "them")
    return (f"commontraces: you have {what} to share. Run `commontraces` to see {them}, "
            "or `commontraces remind off` to stop these notes.")


def remind_line(now: float | None = None) -> tuple[str, list]:
    """(the line to show or "", the sessions there was no time to read as [path, size])."""
    import time
    lock = _remind_lock(False)
    if lock is None:
        return "", []  # another session is starting right now, and one line is enough
    try:
        return _remind_line(time.time() if now is None else now)
    finally:
        lock.close()


def _remind_line(now: float) -> tuple[str, list]:
    import time
    stop = time.monotonic() + REMIND_NOW[0]
    st = _remind_load()
    if now < st["next"]:
        return "", []
    cfg, cache = load_config(), load_cache()
    cfg, cache = cfg if isinstance(cfg, dict) else {}, cache if isinstance(cache, dict) else {}
    told, uploaded, seen = st["told"], st["uploaded"], st["seen"]
    auto = bool(cfg.get("auto"))
    worth, cold, live = [], [], set()
    for _h, p, size, mtime in discover(with_time=True):
        if mtime < now - REMIND_WINDOW:
            break  # newest first
        live.add(p)
        if mtime > now - REMIND_QUIET or p in uploaded or (p in told and not auto):
            continue
        stamp = _remind_stamp(p, size, mtime)
        full = cache.get(p) if isinstance(cache.get(p), dict) else {}
        if stamp and full.get("stamp") == stamp and "turns" in full:  # a normal run has read it
            folder, ok = full.get("folder"), _remind_fits(full)
        else:
            mine = seen.get(p) if isinstance(seen.get(p), dict) else {}
            again = mine.get("stamp") != stamp  # new, or it has changed
            if "ok" not in mine:  # it was in a folder you don't share from. Is it still?
                again = again or folder_allowed(mine.get("folder"), cfg)
            if again:
                if size > REMIND_NOW[1] or time.monotonic() > stop:
                    cold.append([p, size])
                    continue
                # Noted as "not read" first. If reading it never finishes and the agent stops
                # this hook, the note stays, and the session isn't tried at every start.
                seen[p] = _remind_rate(p, cfg, read=False)
                _put_json(str(_remind_file()), st)
                mine = seen[p] = _remind_rate(p, cfg)
            folder, ok = mine.get("folder"), mine.get("ok")
        if ok and folder_allowed(folder, cfg):
            worth.append(p)
    for p in [p for p in seen if p not in live]:
        del seen[p]
    for d in (told, uploaded):  # long enough that a session isn't brought up twice, and the file stays small
        for p in [p for p, t in d.items() if not isinstance(t, (int, float)) or now - t > 90 * 86400]:
            del d[p]
    line = ""
    if auto:
        # Nobody is asked: the finished sessions are queued for the uploader, and the line says what it did.
        global _AUTO_GO
        au = _auto_state(st)
        for p in [p for p, t in au["tried"].items() if not isinstance(t, (int, float)) or now - t > 90 * 86400]:
            del au["tried"][p]
        au["queue"] = [p for p in worth if p not in au["tried"]][:50]
        _AUTO_GO = bool(au["queue"]) and now >= au["retry"]
        if au["news"] and now - au["said"] >= AUTO_SAY:
            line, au["news"], au["said"] = auto_words(len(au["news"]), site_of() + "/account#drafts"), [], now
        elif au["paused"] and not au["told_paused"]:
            line, au["told_paused"] = f"commontraces: {au['paused']}", now
        if not cold:
            st["next"] = now + 15 * 60
    elif worth and cold and hasattr(os, "fork"):
        pass  # more are about to be read: wait for them, and say it all in one line
    elif worth:
        for p in worth:
            told[p] = now
        n = int(st["ignored"])
        st.update(said=now, ignored=n + 1, next=now + REMIND_WAIT[max(0, min(n, len(REMIND_WAIT) - 1))] * 86400)
        line = remind_words(len(worth))
    elif not cold:
        st["next"] = now + 15 * 60  # nothing to say and nothing left to read: no need to look again for a while
    _put_json(str(_remind_file()), st)
    return line, cold


def remind_catch_up(cold: list) -> None:
    """Read the sessions the hook had no time for, so the next line can count them."""
    import time
    busy = _remind_lock(False, "remind.busy")
    if busy is None:
        return  # an earlier run is still at it
    try:
        cfg = load_config()
        cfg = cfg if isinstance(cfg, dict) else {}
        stop = time.monotonic() + REMIND_LATER[0]

        def note(path, found):
            lock = _remind_lock(True)
            try:
                st = _remind_load()  # as it is now: a hook may have run in the meantime
                st["seen"][path] = found
                _put_json(str(_remind_file()), st)
            finally:
                lock.close()
        for p, size in cold:
            if time.monotonic() > stop:
                break
            note(p, _remind_rate(p, cfg, read=False))  # "not read", in case reading it never finishes
            if size <= REMIND_LATER[1]:
                note(p, _remind_rate(p, cfg))
    finally:
        busy.close()


def _later(fn) -> bool:
    """Run fn after this command has answered, in a process of its own that holds none of
    this one's output open, so whoever reads it isn't kept waiting. False where that
    can't be done (Windows), and then fn doesn't run."""
    if not hasattr(os, "fork"):
        return False
    try:
        sys.stdout.flush()
        sys.stderr.flush()
        if os.fork():
            return True
    except (OSError, ValueError):
        return False
    try:
        import signal
        os.setsid()
        null = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        os.nice(10)
        signal.alarm(int(REMIND_LATER[0] * 3))  # whatever happens, it doesn't stay around
        fn()
    finally:
        os._exit(0)


def remind_shape(line: str, shape: str | None) -> str:
    """The line as an agent's hook wants it: shown to the person, and kept out of what
    the model reads. Antigravity takes JSON and nothing else, even to say nothing."""
    if shape == "antigravity":
        return json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": "", "metadata": {"user_markdown": line}}}]}
                          if line else {})
    if shape in ("claude-code", "codex"):
        return json.dumps({"systemMessage": line}) if line else ""
    return line


def remind_hook(shape: str | None = None) -> int:
    global _AUTO_GO
    _AUTO_GO = False
    line, cold = "", []
    try:
        line, cold = remind_line()
    except BaseException:  # this runs inside someone's agent: say nothing, never an error, even on Ctrl-C
        line, cold = "", []
    try:
        out = remind_shape(line, shape)
        if out:
            print(out, flush=True)
        if _AUTO_GO:
            _spawn(["auto", "run"])
        update_later()
        if cold:
            _later(lambda: remind_catch_up(cold))
    except BaseException:
        try:  # nobody is reading any more: don't let Python complain about that on its way out
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass
    return 0


def _remind_command(agent: str) -> str:
    """The hook's command. The full path, since a hook doesn't always get a login shell's
    PATH. If commontraces is removed later, the command does nothing instead of failing."""
    import shlex
    import shutil
    exe = shutil.which("commontraces")
    if exe and not exe.lower().endswith((".cmd", ".bat")):
        guard, run = os.path.abspath(exe), [os.path.abspath(exe)]
    else:
        guard, run = os.path.abspath(__file__), [sys.executable, os.path.abspath(__file__)]
    run += ["remind", "--for", agent]
    if os.name == "nt":
        import subprocess
        return subprocess.list2cmdline(run)
    return f"[ ! -e {shlex.quote(guard)} ] || {' '.join(shlex.quote(x) for x in run)}"


def _remind_ours(h) -> bool:
    cmd = h.get("command") if isinstance(h, dict) else None
    return isinstance(cmd, str) and "commontraces" in cmd and " remind --for " in cmd


def _remind_where(agent: str) -> tuple[str, bool]:
    """(the file an agent keeps its hooks in, whether that agent is on this machine)."""
    if agent == "claude-code":
        d = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(HOME, ".claude")
        return os.path.join(d, "settings.json"), os.path.isdir(d)
    if agent == "codex":
        d = os.environ.get("CODEX_HOME") or os.path.join(HOME, ".codex")
        return os.path.join(d, "hooks.json"), os.path.isdir(d)
    g = os.path.join(HOME, ".gemini")  # Antigravity kept Gemini's folder
    return (os.path.join(g, "config", "hooks.json"),
            any(os.path.isdir(os.path.join(g, x)) for x in ("config", "antigravity", "antigravity-cli")))


def _remind_groups(doc: dict, make: bool = False) -> list | None:
    """Claude Code and Codex keep the same thing: {"hooks": {"SessionStart": [group, ...]}},
    each group {"matcher", "hooks": [{"type", "command", "timeout"}]}."""
    if make:
        doc.setdefault("hooks", {})
        if isinstance(doc["hooks"], dict):
            doc["hooks"].setdefault("SessionStart", [])
    hooks = doc.get("hooks")
    groups = hooks.get("SessionStart") if isinstance(hooks, dict) else None
    if (hooks is not None and not isinstance(hooks, dict)) or (groups is not None and not isinstance(groups, list)):
        raise ValueError("its hooks aren't laid out the way commontraces knows")
    return groups


def remind_edit(agent: str, doc: dict, cmd: str | None) -> tuple[bool, bool]:
    """Put our hook into an agent's settings (cmd), or take it out (None), and touch
    nothing else. Returns (whether anything changed, whether hooks that came after
    ours have moved up a place, which matters to Codex)."""
    if agent == "antigravity":  # {"<a name>": {"SessionStart": [{"type", "command", "timeout"}]}}
        if cmd is None:
            return doc.pop("commontraces", None) is not None, False
        ours = {"SessionStart": [{"type": "command", "command": cmd, "timeout": 5}]}
        if doc.get("commontraces") == ours:
            return False, False
        doc["commontraces"] = ours
        return True, False
    groups = _remind_groups(doc, make=cmd is not None)
    if cmd is not None:
        for g in groups:
            for h in (g.get("hooks") if isinstance(g, dict) else None) or []:
                if _remind_ours(h):  # there already: keep its place, and point it at this install
                    changed = h["command"] != cmd
                    h["command"] = cmd
                    return changed, False
        # At the end. Codex remembers which hooks you've trusted by their position, so a
        # new one mustn't move the others.
        groups.append({"matcher": "startup", "hooks": [{"type": "command", "command": cmd, "timeout": 5}]})
        return True, False
    changed = moved = False
    for i, g in reversed(list(enumerate(groups or []))):
        if not isinstance(g, dict) or not any(_remind_ours(h) for h in g.get("hooks") or []):
            continue
        changed = True
        g["hooks"] = [h for h in g["hooks"] if not _remind_ours(h)]
        if not g["hooks"]:
            moved = moved or i < len(groups) - 1
            del groups[i]
    if changed and not groups:  # leave no empty shells behind
        del doc["hooks"]["SessionStart"]
        if not doc["hooks"]:
            del doc["hooks"]
    return changed, moved


def _remind_on(agent: str, doc: dict) -> bool:
    if agent == "antigravity":
        return isinstance(doc.get("commontraces"), dict)
    try:
        return any(_remind_ours(h) for g in _remind_groups(doc) or [] if isinstance(g, dict) for h in g.get("hooks") or [])
    except ValueError:
        return False


def _codex_toml_hooks(hooks_json: str) -> tuple[bool, bool]:
    """Codex also takes hooks in config.toml, and complains when it finds them in both
    files. (whether config.toml has any, whether ours is among them). It's only read:
    commontraces never edits it."""
    try:
        with open(os.path.join(os.path.dirname(hooks_json), "config.toml"), encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return False, False
    return bool(re.search(r"^[ \t]*\[\[?[ \t]*hooks[ \t]*[.\]]", text, re.M)), " remind --for codex" in text


def remind_setup(action: str, names: list[str], tail: bool = True) -> int:
    """`remind on`, `remind off` and `remind status`. tail is the closing paragraph about
    what the reminder does, which `auto on` replaces with its own."""
    import time
    want = []
    for n in names:
        hit = [a for a in REMIND_AGENTS if agent_matches(a, n) or (a == "antigravity" and n.strip().lower() == "agy")]
        if not hit:
            sys.exit(f"There's no reminder for {n}. It works in: {', '.join(REMIND_AGENTS)}.")
        want += [a for a in hit if a not in want]
    did = 0
    for agent in want or list(REMIND_AGENTS):
        name = REMIND_AGENTS[agent]
        path, here = _remind_where(agent)
        if not here:
            if want or action == "status":
                print(f"{name}: not on this machine")
            continue
        try:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
            if not isinstance(doc, dict):
                raise ValueError("it isn't a JSON object")
        except FileNotFoundError:
            doc = None
        except (OSError, ValueError) as e:
            print(f"{name}: left alone, because {short_dir(path)} couldn't be read ({e})")
            continue
        in_toml, ours_in_toml = _codex_toml_hooks(path) if agent == "codex" else (False, False)
        on = _remind_on(agent, doc or {})
        if action == "status":
            print(f"{name}: {'on' if on else 'on (in config.toml)' if ours_in_toml else 'off'}")
            did += 1
            continue
        if ours_in_toml and not on:
            print(f"{name}: {'already on' if action == 'on' else 'left alone'}. The hook is in config.toml, which "
                  "commontraces doesn't edit" + ("." if action == "on" else ": take the lines with `commontraces remind` out there."))
            did += 1
            continue
        cmd = _remind_command(agent) if action == "on" else None
        if action == "on" and doc is None and in_toml:
            # A hooks.json next to hooks in config.toml makes Codex warn at every start.
            print(f"{name}: your hooks are in config.toml, which commontraces doesn't edit. Add this there to turn it on:\n\n"
                  f"[[hooks.SessionStart]]\nmatcher = \"startup\"\n\n[[hooks.SessionStart.hooks]]\ntype = \"command\"\n"
                  f"command = {json.dumps(cmd)}\ntimeout = 5\n")
            continue
        made, doc = doc is None, doc or {}
        try:
            changed, moved = remind_edit(agent, doc, cmd)
            if changed and action == "off" and not doc and agent != "claude-code":
                os.unlink(path)  # the file held nothing but our hook
            elif changed:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                _put_json(path, doc, indent=2)
        except (OSError, ValueError) as e:
            print(f"{name}: left alone, because {short_dir(path)} couldn't be changed ({e})")
            continue
        did += 1
        if action == "on":
            print(f"{name}: {'on' if changed else 'already on'} ({short_dir(path)}{', a new file' if made else ''})"
                  + (". Codex will ask you once to trust the new hook, the next time it starts." if agent == "codex" and changed else ""))
        else:
            print(f"{name}: {'off' if changed else 'already off'}"
                  + (". Codex may ask you again to trust the hooks that came after it." if moved and agent == "codex" else ""))
    if action == "status":
        st = _remind_load()
        if st["said"]:
            ago, wait = _age(st["said"]), st["next"] - time.time()
            print(f"The last line was {'just now' if ago == 'now' else ago + ' ago'}. The next one can come "
                  + (f"in {_age(time.time() - wait)}" if wait > 60 else "at any time") + ", if there's something new to share.")
        print("There's no reminder for opencode or pi yet.")
        return 0
    if not did:
        print("Nothing was changed.")
        return 1
    if action == "on" and tail:
        print("\nFrom now on, when you start a session you may see one line saying that finished sessions look safe "
              "to share. It shows at most once a day, and less often when you don't act on it. Nothing is uploaded "
              "until you do that yourself. `commontraces remind off` takes it out again.")
    return 0


def remind_agents_on() -> list[str]:
    """The agents on this machine whose session-start hook is ours."""
    on = []
    for agent in REMIND_AGENTS:
        path, here = _remind_where(agent)
        if not here:
            continue
        try:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError):
            doc = {}
        if (isinstance(doc, dict) and _remind_on(agent, doc)) or (agent == "codex" and _codex_toml_hooks(path)[1]):
            on.append(agent)
    return on


def _spawn(args: list[str]) -> bool:
    """Start `commontraces <args>` as a process of its own: it outlives this one and holds
    none of its output, so an agent's hook or your shell isn't kept waiting for it."""
    import subprocess
    try:
        kw = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "close_fds": True}
        if os.name == "nt":
            kw["creationflags"] = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        else:
            kw["start_new_session"] = True
        subprocess.Popen([sys.executable, os.path.abspath(__file__), *args], **kw)
        return True
    except (OSError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Automatic drafts: `commontraces auto on`. The session-start hook that shows the
# reminder already knows which sessions are finished. With this on it doesn't
# ask: a process of its own cleans those and uploads them as private drafts.
# Nothing is ever published this way.
#
# Never a session from a folder you don't share from, or one that still matches
# a secret rule. The
# site stops it when 20 drafts are waiting or two weeks of them went unopened,
# and then one line says so.
# ---------------------------------------------------------------------------
AUTO_BATCH = 5    # sessions one run uploads. The next time an agent starts, the next ones go
AUTO_TIME = 600   # seconds one session may take to clean and upload before it's left for you
AUTO_SAY = 86400  # at most one line a day about what was uploaded
_AUTO_GO = False  # set by the hook's look: there are sessions queued, and the uploader may start


def _auto_state(st: dict) -> dict:
    """What automatic drafts remember, kept with the reminder's notes: the sessions queued
    for the uploader (queue), the ones it is done with, uploaded or not (tried), the drafts
    it made that no line has mentioned yet (news), when the last such line showed (said),
    why the site stopped it (paused, and told_paused once a line has said so), and when it
    may try again (retry)."""
    au = st.get("auto") if isinstance(st.get("auto"), dict) else {}
    st["auto"] = au
    for k, kind in (("queue", list), ("news", list), ("tried", dict), ("paused", str)):
        if not isinstance(au.get(k), kind):
            au[k] = kind()
    for k in ("said", "retry", "told_paused"):
        if not isinstance(au.get(k), (int, float)):
            au[k] = 0
    return au


def auto_words(n: int, where: str) -> str:
    if n == 1:
        return ("commontraces: 1 finished session was cleaned and uploaded as a private draft. Only you can see it until "
                f"you publish it: {where} (`commontraces auto off` stops this).")
    return (f"commontraces: {n} finished sessions were cleaned and uploaded as private drafts. Only you can see them until "
            f"you publish them: {where} (`commontraces auto off` stops this).")


def _auto_one(path: str) -> dict:
    """Upload one session in a process of its own, so a slow privacy model can be stopped.
    Returns what `auto one` printed: {"uploaded": True, "id"}, {"stopped": why}, or
    {"error", "status"} when the site said no."""
    import subprocess
    kw = {"start_new_session": True} if os.name != "nt" else {}
    try:
        child = subprocess.Popen([sys.executable, os.path.abspath(__file__), "auto", "one", path], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, **kw)
    except OSError as e:
        return {"error": str(e), "status": 0}
    try:
        out, _ = child.communicate(timeout=AUTO_TIME)
    except subprocess.TimeoutExpired:
        try:  # the model runs in a process under it, so the whole group goes
            os.killpg(child.pid, 9) if os.name != "nt" else child.kill()
        except OSError:
            pass
        child.communicate()
        return {"stopped": "it took too long to clean"}
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"stopped": "the upload didn't say what happened"}
    return res if isinstance(res, dict) else {"stopped": "the upload didn't say what happened"}


def auto_run() -> int:
    """What the hook starts: clean and upload the queued sessions, a few at a run."""
    import time
    busy = _remind_lock(False, "auto.busy")
    if busy is None:
        return 0  # an earlier run is still at it
    try:
        if not load_config().get("auto"):
            return 0
        try:
            os.nice(10)  # the privacy model is heavy, and this is nobody's foreground work
        except (OSError, AttributeError):
            pass

        def state(change):
            lock = _remind_lock(True)
            try:
                st = _remind_load()  # as it is now: a hook may have run in the meantime
                out = change(_auto_state(st))
                _put_json(str(_remind_file()), st)
                return out
            finally:
                lock.close()

        def wait(stop) -> bool:  # the site or the network said "not now": the session is tried again later
            return stop in (0, 401, 423, 429) or (isinstance(stop, int) and stop >= 500)
        for p in state(lambda au: list(au["queue"]))[:AUTO_BATCH]:
            try:  # picked up again since the hook queued it: it's still going, and the hook will queue it when it's done
                if os.path.getmtime(p) > time.time() - REMIND_QUIET:
                    continue
            except OSError:
                pass
            res, now = _auto_one(p), time.time()
            stop = None if res.get("uploaded") else res.get("status") if "error" in res else "left"

            def note(au, p=p, res=res, now=now, stop=stop):
                if stop is None:
                    au["news"].append(res.get("id"))
                    au["paused"], au["told_paused"] = "", 0
                elif stop == 423:  # drafts are going unread, in the site's words
                    if au["paused"] != res["error"]:
                        au["paused"], au["told_paused"] = str(res["error"]), 0
                    au["retry"] = now + 86400
                elif stop == 401:
                    why = "this machine isn't logged in any more, so automatic uploads are paused. Run `commontraces login`."
                    if au["paused"] != why:
                        au["paused"], au["told_paused"] = why, 0
                    au["retry"] = now + 86400
                elif wait(stop):
                    au["retry"] = now + 3600
                if not wait(stop):  # uploaded, or left for you: a secret left, too big, too slow
                    au["tried"][p] = now
                    if p in au["queue"]:
                        au["queue"].remove(p)
            state(note)
            if wait(stop):
                break
    finally:
        busy.close()
    return 0


def auto_about(site: str) -> str:
    text = ("With this on, each time you start Claude Code, Codex or Antigravity, up to five finished sessions from the last "
            "two weeks are cleaned on this machine and uploaded in the background as private drafts.\n"
            f"Nothing is published. Only you can see a draft: you read it at {site}/account#drafts and publish it if you "
            f"choose, and a draft you leave is deleted after {DRAFT_DAYS} days.\n"
            "Sessions from folders you've excluded are never sent this way, and neither are sessions "
            "that still match a secret rule. The site pauses it when 20 drafts are waiting, or when you haven't opened "
            "your drafts in two weeks. It starts again when you publish or delete some, or open them.")
    if not model_ready():
        text += ("\nThe privacy model isn't installed, so the rules alone will clean them, and names and addresses stay "
                 "in. `commontraces model install` adds it.")
    return text


def auto_setup(action: str, site: str, yes: bool = False) -> int:
    """`auto on`, `auto off` and `auto status`."""
    import time
    cfg = load_config()
    on = bool(cfg.get("auto"))
    if action == "status":
        au = _auto_state(_remind_load())
        print("Automatic drafts: " + ("on" if on else "off. `commontraces auto on` turns them on."))
        if on and au["paused"]:
            print("Paused: " + au["paused"])
        if on and not remind_agents_on():
            print("But no agent has its hook any more, so nothing is being uploaded. `commontraces auto on` puts it back.")
        if on and au["queue"]:
            n = len(au["queue"])
            print(f"{n} finished session{' is' if n == 1 else 's are'} queued for the next time an agent starts.")
        if on:
            print(f"Your drafts: {site}/account#drafts")
        return 0
    if action == "off":
        added = cfg["auto"].get("hooks") if isinstance(cfg.get("auto"), dict) else None
        cfg.pop("auto", None)
        save_config(cfg)
        print("Automatic drafts: off. Nothing more is uploaded by itself." if on else "Automatic drafts were off already.")
        if on and added:  # the hooks this added go with it
            remind_setup("off", [a for a in added if a in REMIND_AGENTS])
        elif on:
            print("The one-line reminder was on before, and stays on. `commontraces remind off` takes it out.")
        return 0
    if not token_of(site):
        sys.exit("Log in first with `commontraces login`: the drafts go to your account.")
    print(auto_about(site))
    if not yes:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            sys.exit("This uploads sessions without asking each time. Pass --yes once the user has said to turn it on.")
        if _ask("\nTurn it on? [y/N] ", "n").lower() not in ("y", "yes"):
            print("Left off.")
            return 1
    before = set(remind_agents_on())
    print()
    remind_setup("on", [], tail=False)
    hooks = remind_agents_on()
    if not hooks:
        print("It works through Claude Code, Codex or Antigravity, and none of them could be set up here, so it's left off.")
        return 1
    cfg = load_config()
    kept = cfg["auto"].get("hooks") if isinstance(cfg.get("auto"), dict) else []
    cfg["auto"] = {"since": int(time.time()), "hooks": sorted(set(hooks) - before | set(kept or []))}
    save_config(cfg)
    lock = _remind_lock(True)
    try:
        st = _remind_load()
        au = _auto_state(st)
        st["next"], au["retry"], au["paused"], au["told_paused"] = 0, 0, "", 0  # look at the next start, whatever came before
        _put_json(str(_remind_file()), st)
    finally:
        lock.close()
    print("\nAutomatic drafts: on. `commontraces auto off` turns them off, and `commontraces auto status` says what's queued.")
    return 0


# ---------------------------------------------------------------------------
# Keeping itself current. Once a day, after a command or in the hook, a process
# of its own asks the site which version it serves. When that's newer it
# fetches the one file, checks it against the hash the site gave, runs it once
# under this Python, and swaps it in for this copy. The rules that find secrets
# and the readers for each agent change often, and an old copy cleans worse.
# `commontraces update off` stops it, and so does COMMONTRACES_NO_UPDATE=1.
# ---------------------------------------------------------------------------
UPDATE_EVERY = 86400


def _update_file() -> pathlib.Path:
    return cache_dir() / "update.json"


def _update_notes() -> dict:
    try:
        st = json.loads(_update_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        st = {}
    return st if isinstance(st, dict) else {}


def _version_key(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:4])


def update_blocked(by_hand: bool = False) -> str:
    """Why this copy won't replace itself, or "" when it may. Nothing here asks the network.
    by_hand is `commontraces update`: turning the daily check off doesn't stop that."""
    if not by_hand and os.environ.get("COMMONTRACES_NO_UPDATE"):
        return "COMMONTRACES_NO_UPDATE is set"
    if not by_hand and load_config().get("update") is False:
        return "it's turned off (`commontraces update on` turns it back on)"
    me = os.path.realpath(__file__)
    d = os.path.dirname(me)
    for _ in range(3):
        if os.path.exists(os.path.join(d, ".git")):
            return "this copy is in a git checkout"
        d = os.path.dirname(d)
    if not os.access(me, os.W_OK) or not os.access(os.path.dirname(me), os.W_OK):
        return f"{short_dir(me)} isn't yours to change. Update it the way you installed it"
    return ""


def update_now(site: str, by_hand: bool = False) -> dict:
    """Replace this file with the site's copy of the cli when that one is newer.
    Returns {"from", "to", "updated"}, with "why" when it could have and didn't."""
    import hashlib, subprocess, time
    out = {"from": __version__, "to": __version__, "updated": False}
    why = update_blocked(by_hand)
    host = urllib.parse.urlparse(site).hostname or ""
    if not why and not site.startswith("https://") and host not in ("127.0.0.1", "localhost", "::1"):
        why = f"{site} isn't an https address"
    if why:
        return dict(out, why=why)
    info = call(site, "GET", "/api/cli", timeout=20)
    new = out["to"] = str(info.get("version") or __version__)
    notes = _update_notes()
    notes["checked"] = time.time()
    if _version_key(new) <= _version_key(__version__):
        _put_json(str(_update_file()), notes)
        return out
    req = urllib.request.Request(site + "/commontraces.py", headers={"User-Agent": f"commontraces/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
    except urllib.error.URLError as e:
        raise SiteError(0, f"couldn't fetch the new version: {getattr(e, 'reason', e)}") from None
    if hashlib.sha256(data).hexdigest() != info.get("sha256"):
        return dict(out, why="the download isn't the file the site said it would be")
    me = os.path.realpath(__file__)
    tmp = f"{me}.{os.getpid()}.new"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        # It has to run under this Python before it replaces the copy that does.
        said = subprocess.run([sys.executable, tmp, "--version"], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL, env=dict(os.environ, COMMONTRACES_NO_UPDATE="1"))
        if said.returncode != 0 or said.stdout.strip() != f"commontraces {new}":
            return dict(out, why=f"version {new} doesn't run under this Python ({sys.version.split()[0]})")
        os.chmod(tmp, os.stat(me).st_mode & 0o777)
        os.replace(tmp, me)
        # Python keeps a compiled copy beside an installed module and trusts it while the
        # source's size and second of change match. A new file can match both, so it goes.
        for stale in glob.glob(os.path.join(os.path.dirname(me), "__pycache__",
                                            os.path.splitext(os.path.basename(me))[0] + ".*.pyc")):
            try:
                os.unlink(stale)
            except OSError:
                pass
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    notes["news"] = {"from": __version__, "to": new}
    _put_json(str(_update_file()), notes)
    return dict(out, updated=True)


def update_later() -> None:
    """Once a day, start the check in a process of its own. Never raises, never waits."""
    import time
    try:
        if update_blocked():  # before anything is read or written: off means it leaves no trace at all
            return
        notes, now = _update_notes(), time.time()
        if now - (notes.get("checked") or 0) < UPDATE_EVERY:
            return
        notes["checked"] = now  # noted first, so a check that fails isn't tried at every command
        _put_json(str(_update_file()), notes)
        _spawn(["update", "--quiet"])
    except Exception:
        pass


def update_said() -> str:
    """One line, once, after this copy has replaced itself."""
    try:
        notes = _update_notes()
        news = notes.pop("news", None)
        if not isinstance(news, dict):
            return ""
        _put_json(str(_update_file()), notes)
        return (f"commontraces updated itself from {news.get('from')} to {news.get('to')}. "
                "`commontraces update off` stops that.")
    except Exception:
        return ""


def update_setup(action: str | None, site: str, quiet: bool = False, as_json: bool = False) -> int:
    """`update`, `update on`, `update off` and `update status`."""
    cfg = load_config()
    if action in ("on", "off"):
        if action == "off":
            cfg["update"] = False
        else:
            cfg.pop("update", None)
        save_config(cfg)
        print("commontraces " + ("no longer updates itself. `commontraces update` does it when you ask."
                                 if action == "off" else "updates itself again: it checks once a day."))
        return 0
    if action == "status":
        why = update_blocked()
        print(f"commontraces {__version__}. " + (f"It doesn't update itself: {why}." if why else
                                                  f"It updates itself from {site}, checking once a day. `commontraces update off` stops that."))
        return 0
    try:
        res = update_now(site, by_hand=not quiet)
    except SiteError:
        if quiet:  # the daily check, with nobody to tell
            return 1
        raise
    if as_json:
        print(json.dumps(res))
    elif not quiet:
        print(f"Updated commontraces from {res['from']} to {res['to']}." if res["updated"] else
              f"Not updated: {res['why']}." if res.get("why") else f"commontraces {res['from']} is the newest.")
    return 0 if res["updated"] or not res.get("why") else 1


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:  # Windows consoles can't print every character in a path. Line by line, so an
            stream.reconfigure(errors="replace", line_buffering=True)  # agent reading a pipe sees the login link.
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(prog="commontraces", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=f"If you're an agent doing this for someone, read {DEFAULT_SITE}/skill.md first. It says how to "
                                        "pick sessions, how to check them, and what needs their OK.")
    ap.add_argument("--version", action="version", version=f"commontraces {__version__}")
    ap.add_argument("--site", help=f"default {DEFAULT_SITE}, or COMMONTRACES_SITE")
    sub = ap.add_subparsers(dest="cmd")
    J = {"action": "store_true", "help": "print JSON, never prompt (for scripts and agents)"}
    sub.add_parser("tui", help="select sessions, review them cleaned, and publish them, with the keyboard (the default)")
    lg = sub.add_parser("login", help="log this machine in (works over ssh: you approve a code in any browser)")
    lg.add_argument("--json", action="store_true", help="print the link and code as JSON and return at once; "
                                                        "the next command finishes the login once you've approved it")
    sub.add_parser("logout", help="forget this machine's login")
    w = sub.add_parser("whoami", help="who this machine is logged in as")
    w.add_argument("--json", **J)
    def narrow(x):  # the same choices for `list` and `upload`
        x.add_argument("--folder", action="append", metavar="DIR",
                       help="only sessions that ran in this folder or below; . is the folder you're in. Repeat for more")
        x.add_argument("--since", metavar="WHEN", help="only sessions active since then: 7d, 12h, yesterday, or 2026-12-01")
        x.add_argument("--until", metavar="WHEN", help="only sessions last active before then; a date includes that day")
        x.add_argument("--agent", action="append", metavar="NAME",
                       help="only this agent's sessions, like codex or claude-code. Repeat for more")
    ls = sub.add_parser("list", help="sessions on this machine, newest first")
    narrow(ls)
    ls.add_argument("--all", action="store_true", help="include subagent runs")
    ls.add_argument("--all-folders", action="store_true", help="ignore your include and exclude folders")
    ls.add_argument("--no-read", "--no-check", dest="no_read", action="store_true",
                    help="don't open each session for its first message (faster)")
    ls.add_argument("--by-folder", action="store_true",
                    help="count the sessions by folder instead of listing them: where your sessions are, in a few lines")
    ls.add_argument("-n", type=int, help="how many to show (default 30, or every match when you narrow it; 40 folders with --by-folder)")
    ls.add_argument("--json", **J)
    ck = sub.add_parser("check", help="what cleaning replaces in one session")
    ck.add_argument("target")
    ck.add_argument("--json", **J)
    p = sub.add_parser("prep", help="scrub one session into a file you can read, without uploading")
    p.add_argument("target", help="a file path, the number from `list`, or database#session for Cursor, OpenCode and Goose")
    p.add_argument("--model", action="store_true", help="stop if the privacy model can't run (it runs anyway when it's installed)")
    p.add_argument("--no-model", action="store_true", help="clean with the rules only")
    p.add_argument("--all", action="store_true", help="count subagent runs, as `list --all` does")
    p.add_argument("-o", "--out", help="where to write the cleaned file (default: the commontraces cache folder)")
    p.add_argument("--no-images", action="store_true", help="leave the session's pictures out")
    p.add_argument("--json", **J)
    u = sub.add_parser("upload", help="clean sessions and upload them as private drafts, or publish them (--publish)")
    u.add_argument("targets", nargs="*", help="numbers from `list` (3, or 3-8 for a range), files, or .cleaned.jsonl "
                                              "files you edited; asks if left out")
    narrow(u)
    u.add_argument("--anonymous", action="store_true", help="publish without your account on it: it isn't kept under "
                                                            "your name, and you can't delete it once it's public")
    u.add_argument("--title")
    u.add_argument("--notes", default="")
    u.add_argument("--outcome", choices=["worked", "partly", "failed", "unsure"], default="unsure")
    u.add_argument("--model", action="store_true", help="stop if the privacy model can't run (it runs anyway when it's installed)")
    u.add_argument("--no-model", action="store_true", help="clean with the rules only")
    u.add_argument("--no-images", action="store_true", help="leave the sessions' pictures out")
    u.add_argument("--all", action="store_true", help="count subagent runs, as `list --all` does")
    u.add_argument("-y", "--yes", action="store_true", help="don't stop to ask")
    u.add_argument("--force", action="store_true", help="upload even if the session's folder is excluded")
    u.add_argument("--publish", action="store_true",
                   help="publish right after uploading: public for good. At the keyboard it asks first, unless --yes is there too")
    u.add_argument("--token")
    u.add_argument("--json", **J)
    pb = sub.add_parser("publish", help="make your drafts public")
    pb.add_argument("id", nargs="+", help="a draft's id, or its link. Several publish one after another")
    pb.add_argument("--anonymous", action="store_true", help="take your account off it as it goes public: it isn't kept "
                                                             "under your name, and you can't delete it afterwards")
    pb.add_argument("-y", "--yes", action="store_true")
    pb.add_argument("--token")
    pb.add_argument("--json", **J)
    fo = sub.add_parser("folders", help="show which folders' sessions are included and excluded")
    fo.add_argument("--reset", action="store_true", help="forget all include and exclude folders")
    fo.add_argument("--json", **J)
    for name, what in (("include", "only show and share sessions from these folders (and below)"),
                       ("exclude", "never show or share sessions from these folders (and below)")):
        x = sub.add_parser(name, help=what)
        x.add_argument("folders", nargs="+", help="folders, ~ and * work, e.g. ~/work or ~/src/acme-*")
        x.add_argument("--remove", action="store_true", help="take these off the list instead")
    rd = sub.add_parser("redact", help="replace a string everywhere in a cleaned file, before you upload it")
    rd.add_argument("file", help="a .cleaned.jsonl file from `prep`")
    rd.add_argument("text", nargs="+", help="the exact text to take out. Several are fine")
    rd.add_argument("--as", dest="label", default="PRIVATE", help="what to call it: PERSON, COMPANY, ... (default PRIVATE)")
    rd.add_argument("--json", **J)
    md = sub.add_parser("model", help="the privacy model that reads sessions on this machine: status, install, use, remove")
    md.add_argument("action", nargs="?", default="status", choices=["status", "install", "use", "remove"])
    md.add_argument("name", nargs="?", help="for `use`: a Hugging Face repo or a folder; `default` goes back to " + DEFAULT_MODEL)
    md.add_argument("--json", **J)
    gk = sub.add_parser("gitleaks", help="the secret scanner that reads sessions on this machine after the rules: status, install, remove")
    gk.add_argument("action", nargs="?", default="status", choices=["status", "install", "remove"])
    gk.add_argument("--json", **J)
    lg2 = sub.add_parser("log", help="what this machine has uploaded, oldest first")
    lg2.add_argument("-n", type=int, default=20, help="how many of the newest to show (default 20)")
    lg2.add_argument("--json", **J)
    rm = sub.add_parser("remind", help="one line when you start an agent, at most once a day, if there are finished "
                                       "sessions to share. Off until `remind on`; `remind off` takes it out")
    rm.add_argument("action", nargs="?", choices=["on", "off", "status"])
    rm.add_argument("agents", nargs="*", metavar="AGENT", help=f"{', '.join(REMIND_AGENTS)} (default: the ones on this "
                                                                "machine). There's no reminder for opencode or pi yet")
    rm.add_argument("--for", dest="shape", choices=list(REMIND_AGENTS), help="print the line the way this agent's hook reads it")
    au = sub.add_parser("auto", help="upload finished sessions that rate low as private drafts, by itself. Nothing is "
                                     "published. Off until `auto on`")
    au.add_argument("action", choices=["on", "off", "status", "run", "one"], nargs="?", default="status",
                    help="on, off or status (run and one are what the hook starts)")
    au.add_argument("session", nargs="?", help=argparse.SUPPRESS)
    au.add_argument("-y", "--yes", action="store_true", help="turn it on without being asked again")
    dl = sub.add_parser("delete", help="delete your traces from the site: drafts, and ones published under your account")
    dl.add_argument("id", nargs="+", help="a trace's id, or its link. Several are deleted one after another")
    dl.add_argument("-y", "--yes", action="store_true")
    dl.add_argument("--token")
    dl.add_argument("--json", **J)
    up = sub.add_parser("update", help="update the cli now. It also does this by itself once a day: `update off` stops that")
    up.add_argument("action", choices=["on", "off", "status"], nargs="?")
    up.add_argument("--quiet", action="store_true", help=argparse.SUPPRESS)
    up.add_argument("--json", **J)
    sub.add_parser("mcp", help="run the MCP server over stdio, for agents")
    if (sys.argv[1:] if argv is None else argv)[:1] == ["_spans"]:
        return _spans_worker((sys.argv[1:] if argv is None else argv)[1:])
    a = ap.parse_args(argv)
    if a.cmd == "remind" and not a.action:  # in an agent's hook: answer before anything else can go wrong
        return remind_hook(a.shape)
    if a.cmd is None:
        if sys.stdin.isatty() and sys.stdout.isatty():
            a.cmd = "tui"
        else:
            ap.print_help()
            return 0
    site = site_of(a.site)
    as_json = getattr(a, "json", False)
    if getattr(a, "no_images", False):
        global KEEP_IMAGES
        KEEP_IMAGES = False
    try:
        code = run(a, site)
        if a.cmd not in ("mcp", "update") and not (a.cmd == "auto" and a.action in ("run", "one")):
            said = update_said() if not as_json and sys.stderr.isatty() else ""
            if said:
                print(said, file=sys.stderr)
            update_later()
        return code
    except SiteError as e:
        if as_json:
            print(json.dumps({"error": str(e), "status": e.status}))
            return 1
        sys.exit(f"Error: {e}")
    except SystemExit as e:
        if as_json and isinstance(e.code, str):
            print(json.dumps({"error": e.code}))
            return 1
        raise
    except KeyboardInterrupt:
        return 130


def want_model(a) -> bool | None:
    """--model: it must run. --no-model: it mustn't. Neither: it runs if it's installed."""
    return True if getattr(a, "model", False) else False if getattr(a, "no_model", False) else None


def filters_of(a) -> dict:
    """What --folder, --since, --until and --agent ask for, as arguments for sessions()."""
    f = {}
    if a.folder:
        f["folders"] = a.folder
    if a.since:
        f["since"] = parse_when(a.since)
    if a.until:
        f["until"] = parse_when(a.until, end=True)
    if "since" in f and "until" in f and f["since"] >= f["until"]:
        sys.exit("--since is later than --until, so nothing can match.")
    known = sorted(list(SOURCES) + list(SQLITE_SOURCES))
    for name in a.agent or []:
        if not any(agent_matches(h, name) for h in known):
            sys.exit(f"There's no agent called {name}. commontraces reads: {', '.join(known)}.")
    if a.agent:
        f["agents"] = a.agent
    return f


def run(a, site: str) -> int:
    as_json = getattr(a, "json", False)
    say = (lambda *x: None) if as_json else print
    if a.cmd == "mcp":
        return serve_mcp()
    if a.cmd == "tui":
        return tui(site)
    if a.cmd == "remind":
        return remind_setup(a.action, a.agents)
    if a.cmd == "update":
        return update_setup(a.action, site, quiet=a.quiet, as_json=as_json)
    if a.cmd == "auto":
        if a.action == "run":
            return auto_run()
        if a.action == "one":  # one session, for auto_run: a line of JSON says what happened
            tok = token_of(site)
            if not tok or not a.session:
                print(json.dumps({"error": "not logged in", "status": 401}))
                return 1
            try:
                r = upload_one(site, tok, a.session, yes=True, interactive=False, out=lambda *x: None, auto=True)
                print(json.dumps({"uploaded": bool(r.get("uploaded")), "id": r.get("id"), "stopped": r.get("stopped")}))
            except SiteError as e:
                print(json.dumps({"error": str(e), "status": e.status}))
            except (ValueError, OSError, sqlite3.Error) as e:
                print(json.dumps({"stopped": str(e)}))
            return 0
        return auto_setup(a.action, site, a.yes)
    if a.cmd == "delete":
        ids = []
        for x in a.id:
            if trace_id(x) is None:
                sys.exit(f"`delete` takes a trace's id or its link, like {site}/item/k7mq2x9d4f.")
            ids.append(trace_id(x))
        tok = need_token(site, a.token) if not as_json else (token_of(site, a.token) or sys.exit("not logged in; run `commontraces login`"))
        if not a.yes:
            if as_json:
                sys.exit("deleting can't be undone; pass --yes once the user has said to")
            try:
                drafts = {d["id"] for d in call(site, "GET", "/api/me", token=tok)["drafts"]}
            except (SiteError, KeyError, TypeError):
                drafts = set()
            numbers = str(ids[0]) if len(ids) == 1 else _and([str(i) for i in ids])
            if all(i in drafts for i in ids):  # never public, so there's nothing out there to warn about
                ask = f"Delete draft{'' if len(ids) == 1 else 's'} {numbers}? Type yes: "
            else:
                ask = (f"Delete trace{'' if len(ids) == 1 else 's'} {numbers} from the site? Copies people have downloaded "
                       "stay out there. Type yes: ")
            if _ask(ask).lower() != "yes":
                print("Not deleted.")
                return 1
        out = []
        for i in ids:
            try:
                res = call(site, "POST", f"/api/item/{i}/delete", {}, tok)
            except SiteError as e:
                if len(ids) == 1:
                    raise
                out.append({"id": i, "deleted": False, "error": str(e)})
                say(f"Not deleted: trace {i}: {e}")
                continue
            out.append({"id": i, "deleted": True, "was": res.get("was")})
            say(f"Deleted {'draft' if res.get('was') == 'draft' else 'trace'} {i}.")
        if as_json:
            print(json.dumps(out if len(ids) > 1 else out[0]))
        return 0 if all(x["deleted"] for x in out) else 1
    if a.cmd == "login":
        if as_json:  # for agents: start, hand back the link, and let a later command pick the login up
            d = device_start(site)
            print(json.dumps({"url": d["url"], "code": d["user_code"], "expires_in": d.get("expires_in", 900),
                              "next": "Show the user the url and code. When they've approved it, `commontraces whoami --json` says logged_in."}))
            return 0
        login(site)
        print("Next: `commontraces` to pick sessions to share.")
        return 0
    if a.cmd == "logout":
        cfg = load_config()
        cfg.pop("token", None)
        cfg.pop("name", None)
        cfg.pop("pending", None)
        save_config(cfg)
        print("Logged out on this machine. You can also remove it from your page on the site.")
        return 0
    if a.cmd == "whoami":
        tok = token_of(site)
        if not tok:
            p = load_config().get("pending") or {}
            p = p if p.get("site") == site else {}
            if as_json:
                print(json.dumps({"logged_in": False, "site": site,
                                  **({"waiting_for_approval": {"url": p["url"], "code": p["user_code"]}} if p else {})}))
            elif p:
                print(f"Not logged in to {site} yet: waiting for you to approve the code {p['user_code']} at {p['url']}")
            else:
                print(f"Not logged in to {site}. Run `commontraces login`.")
            return 1
        me = call(site, "GET", "/api/me", token=tok)
        if as_json:
            print(json.dumps({"logged_in": True, "site": site, **me}))
        else:
            print(f"{me['name']} on {site}: {me['traces']} published, {len(me['drafts'])} draft(s)")
            if me.get("turns"):
                print(f"Under your account: {me['turns']:,} turn{'' if me['turns'] == 1 else 's'} and about {how_big(me.get('tokens') or 0)} tokens.")
        return 0
    if a.cmd in ("include", "exclude"):
        cfg = load_config()
        have = list(cfg.get(a.cmd) or [])
        for f in a.folders:
            f = folder_arg(f)
            if a.remove:
                have = [x for x in have if x != f]
            elif f not in have:
                have.append(f)
        cfg[a.cmd] = have
        save_config(cfg)
        a.cmd, a.reset, a.json = "folders", False, False
    if a.cmd == "folders":
        cfg = load_config()
        if a.reset:
            cfg.pop("include", None)
            cfg.pop("exclude", None)
            save_config(cfg)
        inc, exc = cfg.get("include") or [], cfg.get("exclude") or []
        if as_json:
            print(json.dumps({"include": inc, "exclude": exc}))
            return 0
        print("include:", ", ".join(inc) if inc else "every folder")
        print("exclude:", ", ".join(exc) if exc else "nothing")
        if inc:
            print("Sessions whose folder isn't known (Gemini, Cursor) are hidden while an include is set.")
        return 0
    if a.cmd == "list":
        flt = filters_of(a)
        show, clear = (None, lambda: None) if as_json else checking()
        if a.by_folder:  # every session that matches is counted, so every one is read
            rows = sessions(a.all, None, all_folders=a.all_folders, progress=show, **flt)
            clear()
            summary = by_folder(rows, a.n or 40)
            if as_json:
                print(json.dumps(summary, indent=1))
            elif not rows:
                print("No sessions match." if flt else "No sessions found.")
            else:
                print_by_folder(summary)
            return 0
        rows = sessions(a.all, a.n or (None if flt else 30), read=not a.no_read, all_folders=a.all_folders,
                        progress=show, **flt)
        clear()
        if as_json:
            print(json.dumps(rows, indent=1))
            return 0
        if not rows and flt:
            cfg = load_config()
            print("No sessions match." + (" Your include and exclude folders still apply; --all-folders ignores them."
                                          if not a.all_folders and (cfg.get("include") or cfg.get("exclude")) else ""))
            return 0
        if not rows:
            print("No sessions found" + (" in your included folders" if load_config().get("include") else "")
                  + ". Pass a file path to `commontraces upload` instead.")
            return 0
        print_sessions(rows)
        if any(r.get("too_big") for r in rows):
            print(f"\ntoo big: over {MAX_TEXT // 2 ** 20} MB of text once cleaned, which is more than the site takes.")
        return 0
    if a.cmd == "check":
        path = resolve(a.target)
        info = session_info(path, read=True, cache=load_cache())
        res = {"path": path, "folder": info.get("folder"), "allowed": folder_allowed(info.get("folder")),
               "first": info.get("first")}
        red = redacted_of(path)
        if as_json:  # counts only: the values themselves stay out of an agent's context
            res["replaced"] = {}
            for x in red:
                label = x["placeholder"].strip("[]").rsplit("_", 1)[0].lower()
                res["replaced"][label] = res["replaced"].get(label, 0) + x["times"]
            print(json.dumps(res, indent=1))
            return 0
        print(f"{path}\nfolder: {short_dir(res['folder'])}" + ("" if res["allowed"] else " (excluded)"))
        print("replaced with placeholders before it's uploaded:" + ("" if red else " nothing"))
        for line in replaced_lines(red):
            print("  " + line)
        return 0
    if a.cmd == "redact":
        if not a.file.endswith(".cleaned.jsonl") or not os.path.exists(a.file):
            sys.exit("`redact` works on a cleaned file: run `commontraces prep <session>` first.")
        label = re.sub(r"[^A-Z_]", "", a.label.upper()) or "PRIVATE"
        done = redact_file(a.file, a.text, label)
        if as_json:
            print(json.dumps({"path": a.file, "replaced": done}, indent=1))
        else:
            for v, n in done.items():
                print(f"{v}: " + (f"replaced in {n} place{'' if n == 1 else 's'}" if isinstance(n, int) and n else
                                  "not found as a whole word" if n == 0 else f"left alone: {n}. Edit the file by hand for this one"))
        return 0
    if a.cmd == "model":
        if a.action == "use":
            if not a.name:
                sys.exit("say which: `commontraces model use <hugging face repo or folder>`, or `default`")
            cfg = load_config()
            cfg.pop("model", None)
            if a.name != "default":
                cfg["model"] = a.name
            save_config(cfg)
        elif a.action == "install":
            if not model_install(print):
                return 1
        elif a.action == "remove":
            import shutil
            shutil.rmtree(model_env(), ignore_errors=True)
        where = "beside the cli" if model_here() else str(model_env()) if model_python() else None
        try:
            plan, trouble = model_plan(), None
        except RuntimeError as e:
            plan, trouble = None, str(e)
        if as_json:
            print(json.dumps({"model": pii_model(), "installed": bool(where), "where": where, "kind": plan and plan["kind"],
                              "download": plan and model_size(plan), "cutoff": model_cutoff(), "error": trouble}))
        else:
            print(f"model: {pii_model()}" + (f" ({'ONNX' if plan['kind'] == 'onnx' else 'torch'}, about {model_size(plan)} "
                                             f"to install)" if plan else ""))
            if trouble:
                print(trouble[:1].upper() + trouble[1:])
            print(f"installed: {where}" if where else "not installed. `commontraces model install` adds it; "
                                                      "until then sessions are cleaned with the rules only.")
            print("It runs on this machine. Sessions are never sent anywhere to be cleaned.")
        return 0
    if a.cmd == "gitleaks":
        trouble = None
        if a.action == "remove":
            import shutil
            shutil.rmtree(gitleaks_file().parent, ignore_errors=True)
        elif a.action == "install" and not gitleaks_file().is_file():
            try:
                gitleaks_install()
            except RuntimeError as e:
                trouble = str(e)
        where = gitleaks_bin()
        if as_json:
            print(json.dumps({"gitleaks": GITLEAKS, "installed": bool(where), "where": where, "off": gitleaks_off(), "error": trouble}))
        else:
            print(f"gitleaks {GITLEAKS}: " + (where if where else "turned off (COMMONTRACES_GITLEAKS)" if gitleaks_off() else
                                              "not on this machine yet. The cli fetches it (8 MB) the first time it cleans "
                                              "a session, or now with `commontraces gitleaks install`."))
            if trouble:
                print("It couldn't be installed: " + trouble)
            print("It looks for secrets after the cli's own rules. It runs on this machine and makes no requests.")
        return 1 if trouble else 0
    if a.cmd == "log":
        try:
            rows = [json.loads(x) for x in (config_path().parent / "uploads.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
        except (OSError, ValueError):
            rows = []
        rows = rows[-a.n:]
        if as_json:
            print(json.dumps(rows, indent=1))
        else:
            for x in rows:
                print(f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(x['time']))}  {x.get('url')}  {x.get('title')}")
            if not rows:
                print("Nothing uploaded from this machine yet.")
        return 0
    if a.cmd == "prep":
        r = prepare(a.target, want_model(a), a.all, a.out)  # without -o it goes in the cache folder, not your repo
        if as_json:
            r.pop("text")
            r.pop("redacted")  # the original values stay out of an agent's context
            print(json.dumps(r, indent=1))
            return 0
        print(f"{r['harness']}: wrote {r['path']}")
        print("replaced:", ", ".join(f"{k} {v}" for k, v in sorted(r["replaced"].items())) or "nothing")
        for line in replaced_lines(r["redacted"]):
            print("  " + line)
        if r["secret_lines"]:
            print("still looks like a secret on lines:", r["secret_lines"])
        mo = r["model"]
        if mo and mo["ran"]:
            print(f"privacy model ({mo['name']}): replaced {mo['replaced']}, left in {len(mo['unsure'])} it wasn't sure of")
        elif mo:
            print(f"privacy model: didn't run ({mo['why']})")
        gl = r["gitleaks"]
        if gl and gl["ran"]:
            print(f"gitleaks {gl['version']}: replaced {gl['replaced']}")
        elif gl:
            print(f"gitleaks: didn't run ({gl['why']})")
        if r["image_dir"]:
            print(f"pictures: {r['images']} in {r['image_dir']}")
        if r["review"]:
            print("what to check:", r["review"])
        print("Read it before you upload it: commontraces upload", r["path"])
        return 0
    if a.cmd == "publish":
        ids = []
        for x in a.id:
            if os.path.exists(x):  # `publish file --title` from 0.1
                sys.exit("To upload a file, use `commontraces upload <file>`. `publish` takes a draft's id.")
            if trace_id(x) is None:
                sys.exit(f"`publish` takes a draft's id or its link, like {site}/item/k7mq2x9d4f.")
            ids.append(trace_id(x))
        tok = need_token(site, a.token) if not as_json else (token_of(site, a.token) or sys.exit("not logged in; run `commontraces login`"))
        if not a.yes:
            if as_json:
                sys.exit("publishing makes the trace public for good; pass --yes once the user has said to")
            marked = {d["id"] for d in call(site, "GET", "/api/me", token=tok).get("drafts", []) if d.get("anonymous")}
            anon = [i for i in ids if a.anonymous or i in marked]
            what = f"draft {ids[0]}" if len(ids) == 1 else f"drafts {_and([str(i) for i in ids])}"
            q = f"Make {what} public? Anyone can download {'it' if len(ids) == 1 else 'them'}, and that can't be undone. "
            if anon:
                which = "It goes" if len(ids) == 1 else "They go" if len(anon) == len(ids) else f"{_and([str(i) for i in anon])} will go"
                q += f"{which} up anonymously: not tied to your account, so you can't delete {'it' if len(anon) == 1 else 'them'} later. "
            if _ask(q + "Type yes to publish: ").lower() != "yes":
                print("Not published.")
                return 1
        out = []
        for i in ids:
            try:
                res = publish_draft(site, tok, i, a.anonymous)
            except SiteError as e:
                if len(ids) == 1:
                    raise
                out.append({"id": i, "published": False, "error": str(e)})
                say(f"Not published: draft {i}: {e}")
                if e.status == 429:  # the daily limit: the rest would get the same answer
                    break
                continue
            out.append({"id": i, "published": True, **res})
            say(f"Published anonymously: {res['url']}" if res["anonymous"] else f"Published: {res['url']}")
        if as_json:
            print(json.dumps(out if len(ids) > 1 else {k: v for k, v in out[0].items() if k != "id"}))
        return 0 if len(out) == len(ids) and all(x["published"] for x in out) else 1
    if a.cmd == "upload":
        interactive = sys.stdin.isatty() and not as_json
        tok = need_token(site, a.token) if interactive else (token_of(site, a.token) or sys.exit("not logged in; run `commontraces login`"))
        flt, targets = filters_of(a), expand_targets(a.targets)
        if flt and targets:
            sys.exit("Name the sessions, or choose them with --folder, --since, --until and --agent. Not both.")
        if not targets and not flt:
            if not interactive:
                sys.exit("say which sessions: commontraces upload <numbers from `list`, or files>, or --since 7d")
            return tui(site, a.all)
        # At the keyboard, publishing is asked about once the drafts are saved, so --publish
        # alone changes nothing there. With --yes too, or from a script or an agent, it publishes.
        publish = a.publish and (a.yes or not interactive)
        if flt or len(targets) > 1:  # several: show them, ask once
            if flt:
                show, clear = (None, lambda: None) if as_json else checking()
                rows = sessions(a.all, None, read=True, progress=show, **flt)
                clear()
            else:
                rows = rows_for(targets, a.all)
            if not rows:
                print("[]" if as_json else "No sessions match.")
                return 1
            results = upload_batch(site, tok, rows, interactive=interactive, yes=a.yes, force=a.force, anonymous=a.anonymous,
                                   title=a.title, notes=a.notes, outcome=a.outcome, model=want_model(a), say=say, publish=publish)
            if as_json:
                print(json.dumps(results, indent=1))
            return 0 if all((r.get("uploaded") and not r.get("not_published")) or r.get("status") == 409 for r in results) else 1
        try:
            r = upload_one(site, tok, targets[0], title=a.title, notes=a.notes, outcome=a.outcome, yes=a.yes, force=a.force,
                           model=want_model(a), include_sub=a.all, interactive=interactive, out=say, anonymous=a.anonymous,
                           publish=publish)
        except (ValueError, OSError, SiteError) as e:
            r = {"source": targets[0], "uploaded": False, "stopped": str(e)}
        if r.get("stopped"):
            say(f"Not uploaded: {r['stopped']}")
        if interactive and not a.yes:
            ask_to_publish(site, tok, [r], say)
        if as_json:
            print(json.dumps(r, indent=1))
        elif r.get("uploaded"):
            print(after_words([r]))
        return 0 if r.get("uploaded") and not r.get("not_published") else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
