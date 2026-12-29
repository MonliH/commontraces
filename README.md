<h1><a href="https://commontraces.org"><picture><source media="(prefers-color-scheme: dark)" srcset="server/static/logo-dark.svg"><img src="server/static/logo.svg" width="24" height="24" align="absmiddle" alt=""></picture></a> commontraces</h1>

**Contribute your agent logs to accelerate open-source LLM development.**<br>
[commontraces.org](https://commontraces.org)

<br>

commontraces is a crowdsourced collection of real coding agent traces. Contributors upload their agent traces under CC0 (public domain), after which any person or organization can [download and use](https://commontraces.org/download-data) them for free.

Traces in any language are welcome: English, Chinese, any other language, or a mix of them with code. More languages are better — you don't need to translate whole session into English, and titles and notes can be in the session's language too.

Current closed-source AI labs see an enormous number of real sessions through their own products, and can mine them for training data. The open-source community and the open-weight labs have almost none of these real sessions. The goal of commontraces is to give everyone access to that data to accelerate open-source LLM research.

**Privacy.** Our upload CLI redacts keys and personal details locally, on your device. You can also flag sessions that shouldn't be uploaded at all using your own coding agent. You don't need an email to start contributing, and you can publish anonymously, in which case we don't store who the author was at all.

The [FAQ](https://commontraces.org/faq#cleaning) has more on how we protect your privacy.

```sh
curl -fsSL https://commontraces.org/install.sh | sh      # macOS, Linux. It logs you in: approve a code in any browser
irm https://commontraces.org/install.ps1 | iex           # Windows PowerShell
commontraces           # choose which sessions to share
```

The installer uses [uv](https://docs.astral.sh/uv/) if you have it, and plain Python 3.9+ otherwise. With uv you can also run it without installing: `uvx commontraces`. You can also skip the cli and upload a file in the browser, where the same rules run on your computer before anything is sent.

The cli updates itself, because an old copy has older rules for finding secrets. Once a day it asks the site which version it serves. If there's a newer one, it downloads the file and checks it against the hash from the site. It runs the new file once with the same Python before it replaces the old copy, in the background. A copy in a git checkout, or one you can't write to, doesn't update itself. `commontraces update off` stops it, and `commontraces update` does it when you say.

## What happens to a session

1. **It's cleaned on your machine.** Pattern rules replace keys, tokens, emails and the like, and gitleaks scans the result and replaces what it flags. If you install the privacy model, it runs next, also on your machine, and replaces the names and addresses it's sure of. No session is sent to us or to any other service to be cleaned or checked.
2. **You review it, or your agent does.** The cli writes the cleaned file, and beside it a short file that says what was replaced and what the model wasn't sure about. Pictures are saved as files to look at too.
3. **You publish it.** On the cli's review screen, press `p`, then `y` to confirm. An agent publishes the sessions you agreed to once it has read them. From then on the trace is public domain, and copies people have downloaded can't be pulled back. It's never shown with your name, and you can publish it with no record that it was yours.

If you'd rather read a trace on the site first, save it as a private draft. Only you can see a draft, and one you don't publish is deleted after 7 days.

Nothing is ever published by itself. Nothing is uploaded by itself either, unless you turn on [automatic drafts](#automatic-drafts).

## Let your agent do it

Paste this into Claude Code, Codex or any other agent:

```text
Help me share my coding-agent sessions on commontraces.org, using the installed commontraces CLI. Read commontraces.org/skill.md first. Suggest which sessions to share, and wait for my answer before you clean or upload anything.
```

You don't need to edit it. The agent shows where your sessions are and which ones it would share, then waits for your answer: say yes, or pick something else, such as one project or your open-source work. Cleaning runs on your machine. The agent reads each cleaned file and publishes it if nothing private is left, then tells you which ones it left out. There's no second step on the site, unless you ask it for drafts to read first.

## Pi

This repository is also a Pi package: an extension plus the agent skill above, **off by default per session**. Install the cli first, then the package:

```sh
curl -fsSL https://commontraces.org/install.sh | sh
pi install git:github.com/MonliH/commontraces
```

In a Pi session:

| | |
|---|---|
| `/commontraces on` | Load the commontraces skill for this session and reload; `/skill:commontraces` works while on |
| `/commontraces off` | Unload the skill for this session and reload; new sessions start off |
| `/commontraces status` | Say whether the skill is on for this session |
| `/commontraces share` | Ask the agent to share this session with the skill. It waits for your answer before cleaning, uploading or publishing anything |
| `/commontraces upload` | Clean this session and upload it as a private draft (never `--publish`), after a confirmation |

The choice is a `commontraces` entry on the session branch, so reload, resume and fork keep it and `/tree` follows the active branch (warning to `/reload` when it differs from the loaded skill). Uploads only happen when you run one of these commands or agree to a share: nothing uploads on a turn boundary.

The skill is `pi/skills/commontraces/SKILL.md`, a copy of `server/install/SKILL.md` with `https://commontraces.org` for `__SITE__`. It is deliberately left out of `package.json`'s `pi.skills`: the extension contributes it through `resources_discover` only after `/commontraces on`. The cli must be on Pi's `PATH`.

## Commands

| | |
|---|---|
| `commontraces` | browse sessions, then review and publish |
| `commontraces list` | sessions on this machine, newest first, with folder and first message |
| `commontraces check 3` | each value that cleaning replaces in session 3 |
| `commontraces prep 3` | write session 3's cleaned file without uploading, to read or edit |
| `commontraces redact file "Acme Corp"` | replace a string everywhere in a cleaned file |
| `commontraces upload 3` | clean, check and upload session 3 as a private draft, then ask whether to publish it |
| `commontraces upload --since 7d` | several at once, by date, folder or agent |
| `commontraces publish <id>` | make a draft public. The id is the end of its link |
| `commontraces delete <id>` | delete a draft, or a trace you published under your account |
| `commontraces log` | what this machine has uploaded |
| `commontraces model install` | add the privacy model, if your install didn't (see Cleaning) |
| `commontraces include ~/oss` | only share sessions from these folders |
| `commontraces exclude ~/work` | never share sessions from these folders |
| `commontraces remind on` | one line when you start an agent if you have finished sessions to share |
| `commontraces auto on` | upload finished sessions as private drafts, without asking each time |
| `commontraces update off` | stop the cli from updating itself |
| `commontraces mcp` | an MCP server over stdio, for agents that take one |

Every command that agents use takes `--json` and then never prompts. `upload` stops without uploading when a secret is left or the trace is too big: 10 MB of text, or 25 MB with its pictures. It also stops when the session's folder is excluded, unless you pass `--force`. `upload --publish --yes` publishes the trace instead of leaving a draft.

## Cleaning

Cleaning has three passes, and all of them run on your computer.

**Rules.** Patterns replace API keys, tokens, private keys, cookies, passwords in URLs, emails, phone numbers, card numbers, public IPs and your username in file paths. Each value gets a placeholder like `[EMAIL_1]`, the same one every time it appears, so the trace still reads right.

**gitleaks.** [gitleaks](https://github.com/gitleaks/gitleaks) is an open-source secret scanner (MIT). The cli runs it unmodified, with its default rules and no custom config, over what the pattern rules left, and replaces what it flags. If it flags something the cli can't replace safely (under 6 characters, or not found word for word), the upload stops and names the lines. The cli downloads one fixed release (8.30.1, 8 MB) the first time it cleans a session and checks the download against a SHA-256 that ships with the cli. gitleaks runs locally on piped text and makes no network requests. The site runs the same release on every upload and refuses any upload it flags. Set `COMMONTRACES_GITLEAKS=off` to skip this pass; the cli says so when it didn't run.

**The privacy model.** We trained [jonathanli/commontraces-redactor](https://huggingface.co/jonathanli/commontraces-redactor) for coding-agent traces. It reads the session after the rules and replaces personal details it's sure of, such as names and addresses. The installer sets it up by default (to skip it, use `curl -fsSL https://commontraces.org/install.sh | sh -s -- --no-model`, or on Windows `& ([scriptblock]::Create((irm https://commontraces.org/install.ps1))) -NoModel`). If you installed with `uv tool install` or `pip`, the cli installs it before your first upload. It takes about 300 MB of disk, and you can run `commontraces model install` at any time. It runs on a CPU. A 1 MB session took about 14 seconds on 4 cores of our test machine. The cli fetches one fixed version of the model, so a change to its repository doesn't change what runs on your machine. Without the model you get the rules alone, and the cli says so. `commontraces model use <hugging face repo or folder>` swaps in another token-classification model, saved for torch or as ONNX.

**What it writes.** `commontraces prep 3` leaves these side by side:

- `name.cleaned.jsonl`, the cleaned session. This is what gets uploaded.
- `name.review.json`: what was replaced, and the text the model tagged but wasn't sure enough to replace, each with its line in the cleaned file.
- `name.images/`, the session's pictures as files, if it has any.

To take something else out, run `commontraces redact name.cleaned.jsonl "Acme Corp" --as COMPANY`, or edit the file. Then `commontraces upload name.cleaned.jsonl` sends it as it stands.

No pass recognizes a company or a project name, so you or your agent still need to read the cleaned file.

## Pictures

Screenshots and other pictures in a session are kept with its trace: PNG, JPEG, GIF and WebP, up to 20 in a trace and 5 MB each. PDFs and other attached files are left out for now, with a note where each one stood.

Pictures in a session are uploaded with it, and nothing checks what's in them. They are saved beside the cleaned file as plain files you can open. Delete one to leave it out, or pass `--no-images` to leave them all out. On the draft's page each picture has its own button to take it out.

## Several at once

```sh
commontraces upload 3-8 12                         # sessions 3 to 8 and 12 from the list
commontraces upload --since 7d                     # sessions from the last 7 days
commontraces upload --since 2026-12-01 --until 2026-12-07
commontraces upload --folder ~/oss/tool            # sessions that ran in one project
commontraces upload --folder . --since yesterday   # this project, since yesterday
commontraces upload --agent codex --since 2w       # Codex sessions from the last two weeks
```

`list` takes the same options, so you can look first: `commontraces list --folder . --since 7d`. Add `--by-folder` to see where your sessions are, one line for each folder.

- `--since` and `--until` go by when a session was last active. They take `12h`, `7d`, `2w`, `today`, `yesterday` or a date. A date in `--until` includes that day.
- `--folder` takes the folders below it too.
- `--folder` and `--agent` can be repeated.

A batch shows what matched and asks once before uploading, then titles each draft with the session's first message. Running the same command again skips what's already on the site. When the drafts are saved it asks whether to publish them now. Type yes, or press enter to keep them as drafts and publish later with `commontraces publish <id> <id>`.

`commontraces` on its own opens a list of your sessions. Select some and press enter to review them in a table while they are cleaned on your machine. Each row has a progress bar and how many values were replaced, and you can rename a session or leave it out. Press `p` then `y` to publish, or `d` to save private drafts and read them on the site first. `e` writes a list for your agent to check and publish, with a prompt to paste into it.

## Reminders

`commontraces remind on` adds a note to Claude Code and Codex. When one of them starts and you have finished sessions you haven't shared, you see one line saying how many. It appears at most once a day, and less often if you ignore it. Nothing is uploaded. Antigravity's terminal app doesn't show the line yet. It's off until you turn it on, and `commontraces remind off` takes it out again.

## Automatic drafts

Automatic uploads are off by default. `commontraces auto on` turns them on. From then on the cli can upload a private draft without asking you to pick that session. Nothing is published: only you can see a draft, and you publish the ones you choose.

Each time you start Claude Code, Codex or Antigravity, the cli cleans finished sessions from the last two weeks on your machine and uploads up to five of them as private drafts, in the background. What it takes and what it leaves:

- sessions finished for at least an hour, with at least three requests in them
- nothing from a folder you've excluded, and nothing that still matches a secret rule after cleaning
- nothing that takes more than ten minutes to clean, which is left for you to upload by hand

A session you pick up again after it was uploaded isn't uploaded a second time.

The site pauses automatic uploads when 20 drafts are waiting, or when you haven't opened your drafts in two weeks. Publish or delete some, or open your drafts, and they start again. At most once a day, one line tells you that drafts were uploaded. `commontraces auto status` says what's queued, and `commontraces auto off` turns it off.

## Anonymous traces

A trace is never shown with your username, unless you choose to list your traces on your public profile. Your account still records which traces are yours, so that you can find them and delete them.

To leave no link to your account, publish anonymously: tick the box on the draft's page, or pass `--anonymous` to `commontraces upload` or `commontraces publish`. A draft still belongs to your account, because only you may read it. When the trace goes public, the site removes your account from it. After that it isn't in your list, and you can't delete it. Only an admin can.

Your page counts what you've shared: the number of traces, and the turns and tokens in the ones under your account. Only you see it, unless you make your profile public there. A public profile, at `/user/<name>`, shows your username and the traces, turns and tokens under your account, without counting anonymous ones. You can also have it list your traces. Your name still isn't on the traces themselves or in the data. On your own page, an anonymous trace adds one to the number of traces and nothing else. If its turns and tokens were added too, the totals could be matched against the public traces to work out which one was yours.

## Supported agents

| Agent | Where sessions live |
|---|---|
| Claude Code | `~/.claude/projects` |
| Codex | `~/.codex/sessions` |
| Antigravity | `~/.gemini/antigravity-cli/conversations` |
| Gemini CLI (older sessions) | `~/.gemini/tmp/*/chats` |
| Qwen Code | `~/.qwen/projects/*/chats` |
| GitHub Copilot CLI | `~/.copilot/session-state` |
| Cline, Roo Code, Kilo | your editor's `globalStorage/*/tasks` |
| Continue | `~/.continue/sessions` |
| Pi, Factory Droid | `~/.pi/agent/sessions`, `~/.factory/sessions` |
| Cursor (editor) | `Cursor/User/globalStorage/state.vscdb` in your app data folder |
| Cursor CLI | `~/.cursor/chats` |
| OpenCode | `~/.local/share/opencode/opencode.db` |
| Goose | `~/.local/share/goose/sessions/sessions.db` |

OpenAI-style message lists and Hugging Face trace files work too. Antigravity, Cursor, OpenCode and Goose keep sessions in SQLite databases, so use the cli for them: `commontraces list` shows each session, and `prep` reads the database without changing it.

Each session becomes [Hugging Face's trace format](https://huggingface.co/docs/hub/en/session-traces-format). Instructions the agent adds to your messages (CLAUDE.md, AGENTS.md, system prompts) and metadata like your working directory are dropped.

For Claude Code and Codex, the header (the file's first line) also says what the session used, where its log does:

- `usage`: tokens in the session's own model calls, not its sub-agents'. The four counts don't overlap: `input_tokens` leaves out what was read from or written to the cache.
- `subagents`: how many it started, and their `usage` together. Without this field, whether it started any isn't known.
- `duration_ms`: from the first message to the last, waiting for you included. The times themselves aren't kept.
- `harness_version`: the agent's version.

## How good is the cleaning?

We planted fake secrets and personal details into 40 real coding-agent sessions and checked what each method removed:

| Method | Keys and tokens | Emails, phones | Names | Addresses | Speed |
|---|---|---|---|---|---|
| Rules | 100% | 100% | 0% | 0% | ~0.3 s/MB |
| Rules + the privacy model | 100% | 100% | 100% | 100% | ~14 s/MB on a 4-core CPU |
| gitleaks alone | 75% | 0% | 0% | 0% | ~1.4 s/MB |

A name here is a first and last name. An address is a street with its town and postcode. The model also took out all 40 streets that had no town after them ("ship it to 606 Wexford Rd").

The planted keys are kinds our rules were written for, and gitleaks alone missed a quarter of them. So it runs after the rules, not in place of them. What it adds shows up on real sessions. We cleaned 280 of our own (152 MB of text) with the rules, then ran gitleaks over the result. It found 99 more values in 25 sessions. Most were hashes and ids stored under names like `key`, and a few were real credentials, such as a password passed to `curl -u`. With gitleaks as the second pass, a gitleaks re-scan of the cleaned sessions finds nothing.

Rules are precise but don't know what a name is. The model knows names and addresses, but a planted value is easier to find than a real one, so don't read 100% as a promise. Company names, places and links the model tags stay in, since most are public, and go into the review file for you to check. No pass is perfect, so read every trace before you publish it. The script is in [`eval/`](eval/).

To see what the model flags in your own sessions, run `uv run eval/flag_review.py`. It writes one private page per session: the session as the rules left it, every piece of text the model tagged with its label and score, and each place the cli would put a placeholder. You mark the false flags there and download the list.

## Getting the data

Everything published is CC0, and you don't need an account to download it. [commontraces.org/download-data](https://commontraces.org/download-data) has an index with one line for each trace: its title, agent, model, steps, pictures, feedback and the address of its file. Each trace is its own JSONL file.

## Run the site

```sh
cd server
pip install -r requirements.txt
CP_SECRET=$(openssl rand -hex 32) uvicorn app:app --port 8000
```

That uses SQLite and a local folder. For production:

- **Database:** set `DATABASE_URL` to Postgres (Supabase works). It holds accounts, metadata and the search index.
- **Files:** set `CP_BUCKET` to an S3-compatible bucket for trace files. We use Cloudflare R2, which doesn't charge for downloads.
- **Uploads straight to the bucket:** with `CP_BUCKET` set, the site and the cli get a short-lived signed URL and send the file to the bucket themselves. The server reads it back once to check it for secrets and convert it, then saves the compressed result. In the bucket's CORS settings, allow `PUT` with a `Content-Type` header from your site. Uploads that never become a draft are deleted from `incoming/` after a day.
- **Downloads straight from the bucket:** give the bucket a public domain, set `CP_PUBLIC_URL` to it, and allow `GET` from your site in CORS too. Trace pages and downloads then read from the bucket, so the server only sends small HTML pages. Drafts stay on random, unlisted keys, and their owner reads them through signed links that last ten minutes.
- **The index:** with `CP_PUBLIC_URL` set, the site writes `exports/index.jsonl.gz` once a day, and again a few minutes after a trace is published, deleted or hidden. To run it from cron instead, set `CP_EXPORT_HOURS=0` and schedule `python export.py`.
- **Moderation:** the first account to sign up is the admin. Its account page lists flagged and hidden traces. An admin can hide a trace at once, put a hidden one back, and delete any trace or feedback.
- **Bot check (optional):** set `CP_TURNSTILE_SITEKEY` and `CP_TURNSTILE_SECRET` to add Cloudflare Turnstile to sign-up.
- **Email (optional):** set `CP_RESEND_KEY` to a [Resend](https://resend.com) API key and `CP_MAIL_FROM` to an address on a domain Resend has verified, such as `commontraces <noreply@example.org>`. Sign-up then offers an optional email field. A confirmed email can reset a forgotten password. People who tick the box get a reminder after a month without an upload, three in a row at most, and `python server/news.py "Subject" body.txt` mails them project news. Without both settings the site never asks for an email.
- **Usage events (optional):** set `CP_POSTHOG_KEY` to a [PostHog](https://posthog.com) project key to have the server report events such as browser page views and requests for the install script. The site loads no PostHog script in the browser and sets no PostHog cookie. A copy button tells this server it was pressed, and the server reports that too. Events use page routes such as `/item/{iid}`. The daily visitor id is a keyed hash of the IP address, and a trace published anonymously is reported without it. PostHog receives no IP addresses, usernames, emails, trace ids, titles or trace text. Add `CP_POSTHOG_HOST` for a project that isn't on PostHog's US cloud. `count()` in `server/app.py` lists every event.

The server checks every upload for secrets again and refuses any that still match. It never sees your original file, and it sends what you upload to no model.

See [`server/.env.example`](server/.env.example) for every setting, and [DEPLOY.md](DEPLOY.md) for a full Railway, Supabase and R2 setup.

## Layout

```
cli/      commontraces: find, convert, clean, check, upload; TUI and MCP server. One file, no dependencies.
server/   the site: FastAPI, server-rendered pages, Postgres or SQLite, S3 or local files
eval/     the cleaning comparison above, and the page for reviewing what the model flags
pi/       Pi package: opt-in per-session extension and its copy of the agent skill
```

## Development

```sh
pip install pytest httpx moto -r server/requirements.txt
pytest cli/tests server/tests
```

Server tests run against Postgres too if you set `DATABASE_URL`.

The Pi extension has its own checks (Node 24 for the first, and a Pi binary for the second):

```sh
node --experimental-strip-types pi/tests/commontraces.mjs
python3 pi/tests/commontraces-pi.py /path/to/pi
```

Releases of the cli go to PyPI as `commontraces`. To make one, set `__version__` in `cli/commontraces.py`, push, and push a tag of `v` plus that version (`git tag v0.4.1 && git push origin v0.4.1`), or publish a GitHub release with that tag. [The workflow](.github/workflows/publish.yml) tests, builds and uploads it. There is no token to keep, since PyPI trusts that workflow.

## Found a leak?

If you see a secret or someone's personal details in a published trace, flag it on the site. Three flags hide a trace, and admins can hide it at once. If the secret is yours, rotate it: once it's public, assume someone has it.

## License

MIT for the code. Everything published on the site is [CC0](https://creativecommons.org/publicdomain/zero/1.0/).
