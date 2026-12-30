# commontraces

The command-line tool for [commontraces.org](https://commontraces.org), a public-domain collection of real coding-agent sessions shared by the people who ran them. It cleans the sessions already on your computer and uploads the ones you pick as private drafts.

```sh
uv tool install commontraces    # or: pipx install commontraces
commontraces login              # approve a code in any browser
commontraces                    # pick sessions with the keyboard and upload them as private drafts
```

It needs Python 3.9 or newer and nothing else.

## What happens to a session

Cleaning runs on your computer. Rules replace keys, tokens, emails and the like with placeholders such as `[EMAIL_1]`. If you install the privacy model (`commontraces model install`), it runs next, also on your computer, and replaces the names and addresses it's sure of. No session is sent to the site or to any other service to be cleaned or checked.

The cli writes the cleaned file, and beside it a short file that says what was replaced and what the model wasn't sure about, so you or your agent can read it before you upload. An upload is a private draft that only you can see. It becomes public, and public domain (CC0), only when you publish it.

You pick what's uploaded, unless you turn on automatic drafts with `commontraces auto on`. With that on, starting Claude Code, Codex or Antigravity cleans and uploads up to five finished sessions from the last two weeks as private drafts, before you've read them. Publishing is still yours to do.

The cli updates itself, because an old copy has older rules for finding secrets. Once a day it asks commontraces.org which version it serves. If there's a newer one, it downloads the file and checks it against the hash from the site. It runs the new file once with the same Python before it replaces the old copy, in the background. A copy in a git checkout, or one you can't write to, doesn't update itself. `commontraces update off` stops it, and `commontraces update` does it when you say.

## When code looks like an email address

Run `commontraces check 3 --email-hints` to see which email matches might be code. You can also use `commontraces prep 3 --no-model --email-hints` to get hints without running the separate privacy model. The small classifier ships in the cli and runs locally. It leaves every match masked.

For example, `[EMAIL_1] occurrence 2` refers to the second replacement of that value. Check that occurrence in the original session before editing your cleaned copy. A hint can be wrong, even when it appears inside code. With `--json`, the optional `email_hints` list contains only placeholders and occurrence numbers. Hints are limited to 20 per session and are not written to the cleaned file or uploaded.

## With an agent

Paste the prompt from [commontraces.org](https://commontraces.org) into your agent, and it does the steps above with this cli. Every command takes `--json`, and `commontraces mcp` is an MCP server over stdio for agents that take one.

Sessions from Claude Code, Codex, Antigravity, Cursor, Copilot CLI, Cline, OpenCode, Goose and several other agents are read. The [FAQ](https://commontraces.org/faq) covers the rest, and the code is at [github.com/MonliH/commontraces](https://github.com/MonliH/commontraces).
