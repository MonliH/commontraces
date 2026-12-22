---
name: commontraces
description: Share the user's coding-agent sessions on commontraces (https://commontraces.org), a public dataset of agent traces. Use when the user asks to share, upload, contribute or publish a session or trace there. Covers asking which sessions to share, cleaning them on this machine, checking them for company and personal information, and publishing the ones with nothing private left in them.
---

# Sharing sessions on commontraces

commontraces is a public-domain dataset of agent traces with feedback. Once a trace is published, anyone can download it, and copies people have downloaded can't be pulled back. Your job is to get the user's sessions there with nothing private in them, and to publish only what they agreed to.

The workflow is four steps:

1. **Ask.** Show the user where their sessions are and which ones you'd publish, and ask if that's what they want.
2. **Wait.** Do nothing more until they answer.
3. **Clean.** Run `commontraces prep` on each session they agreed to. It runs the rules, gitleaks and the privacy model on this machine.
4. **Check and publish.** Read each cleaned file and take out anything private the cleaning missed. Publish it once nothing private is left. If you can't be sure of that, leave the session out and tell the user why.

The user's yes in step 2 is what lets you publish, so your question has to say that the sessions will be public. They don't need to open each one on the site afterwards. If they'd rather read the traces first, save private drafts instead: see Drafts below.

If the user gives you a file named `to-check-<date>.md`, they picked those sessions in the cli themselves and it has cleaned them. Check the login as step 3 says, then do step 4 for each session: the list gives its cleaned copy, its review file, and the command that publishes it under the title they chose. Publish only if the user's message asks you to, as the prompt the cli gives them does. If it doesn't say, save drafts and ask.

Pass `--json` to the commands below that take it, and they never prompt. If the cli doesn't know one of them, it's out of date: run `commontraces update`.

## Before you start: check the cli

Run `commontraces whoami --json`.

- If the command isn't found, offer to install it: `curl -fsSL https://commontraces.org/install.sh | sh` on macOS and Linux, or `irm https://commontraces.org/install.ps1 | iex` in Windows PowerShell. It may land in `~/.local/bin`, which isn't always on your PATH.
- If it says `"logged_in": false`, leave the login until the user has answered in step 2. Listing sessions doesn't need it.

## 1. Ask what to share

People want different things here: everything that's safe, only their open-source work, only one project, or only one topic, such as their math research. So ask before you pick, and make your first message a recommendation the user can accept with a yes.

Run `commontraces list --since 6mo --by-folder --json`. It counts the sessions of the last six months by the folder they ran in, and gives the first message of each folder's newest one. It gives the 40 folders with the most sessions and counts the rest under `more_folders`. Use another time span if the user named one.

Then send the user one short message that says:

- how many sessions they have, and the few folders that hold most of them
- which folders you'd publish from, and which you'd leave out because they look like work for someone else or something personal
- what a yes starts: you clean and read each one, then publish the ones with nothing private left, and a published trace is public domain
- that they can say yes, or tell you what they'd rather share

For example:

> You have 161 sessions from the last six months: 41 in `~/oss/tablekit`, 30 in `~/research/lattices` and 90 in `~/work/acme-api`.
>
> I'd share the 71 in tablekit and lattices. I'd leave out acme-api, which looks like work for an employer.
>
> If you say yes, I'll clean each one on this machine, read it for anything private, and publish the ones that pass. They'd be public domain from then on. Or tell me what you'd rather share: one project, one topic, or only your open-source work.

If the user's first message already names a folder, ask about that folder: how many sessions it holds, and that a yes publishes them. A topic needs their OK on the sessions you pick for it, as step 2 says.

Skip the question only when the user names the sessions themselves. For "share this session", find it with `commontraces list --json`: the session you're running in is usually near the top, and it may still be growing. If more than one could be the one they mean, ask which. Then go on to step 3: asking you to share it is their say-so to publish it.

The user can keep folders out with `commontraces exclude <folder>`. Sessions from those folders aren't listed. Don't go around that.

## 2. Wait for the answer

Don't clean or publish anything, or install the privacy model, until the user has answered.

- If they say yes, the sessions you proposed are the list.
- If they name folders or a time span, that's the list. `commontraces list --folder <dir> --since <when> --json` gives it. Keep `--since 6mo` unless they named another span. `--folder`, `--since`, `--until` and `--agent` combine, and `.` is the current folder.
- If they name a topic or a kind of work, you have to judge which sessions match. `commontraces list --since 6mo --json` gives each session's folder and first message. Pick the ones that match, show the user that list, and wait for their OK.
- If they want to read the traces before they're public, save private drafts in step 4 and give them the links: see Drafts below.

Their answer covers the rest of the workflow for those sessions, so you don't ask again before you publish each one. If the list is longer than about twenty, say so, and work through it newest first. Tell the user how far you are after every ten, and keep going without waiting for a reply.

## 3. Clean each one

Two things first, if they're missing:

- The login. If `whoami` said `"logged_in": false`, run `commontraces login --json`. It returns a link and a code at once. Show both to the user and ask them to approve the code in a browser, on any device. The machine you're on doesn't need a browser. When they say they have, run `commontraces whoami --json` again, which finishes the login.
- The privacy model. Run `commontraces model --json`. If `"installed"` is false, run `commontraces model install` (one time, about 300 MB of disk) without waiting for another reply, and tell the user you did. The model runs on this machine and catches names and addresses, which the pattern rules miss. If the install fails, or the user has said they don't want it, carry on. You are then the only check for names and addresses.

Then, for each session:

`commontraces prep <number or path> --json`

This converts the session to the shared trace format and cleans it in three passes, all on this machine. Rules replace keys, tokens, emails, phone numbers, public IPs and the user's username with placeholders like `[EMAIL_1]`. Then gitleaks, an open-source secret scanner the cli fetches once, scans the result with its own default rules. The cli replaces what it flags, and if it can't replace a match safely, `upload` stops and names the lines. Last, the privacy model, if it's installed, replaces the names and addresses it's sure of. No session text leaves this machine.

For a long session, run `prep` in the background and wait for it. The model takes about 14 seconds for a 1 MB session on 4 cores, and longer on a smaller machine.

It prints the paths of what it wrote:

- `path`: the cleaned file. This is what gets published.
- `review`: a small JSON file that says what was replaced, and under `unsure` the text the model tagged but left in, each with its line in the cleaned file.
- `image_dir`: the session's pictures as files, when it has any.

## 4. Check each one, and publish it if nothing private is left

Read the review file, then every line of the cleaned file, in chunks if it's long. A sample or a keyword search isn't enough. If you can't read all of it, leave the session out and tell the user why. The rules are good at keys and the model is fair at people's names. Neither knows a company, a customer or an internal project when it sees one. Look for:

- people's names, and emails or handles the rules missed
- company, client and customer names, and anything about them that isn't public
- internal hostnames, URLs, IPs, ports, and paths that reveal an employer or a customer
- private repo names, and code or documents that aren't the user's to share
- secrets in unusual formats: passwords in commands, connection strings, cookies, tokens in URLs

To take one out, run `commontraces redact <cleaned file> "the exact text" --as COMPANY`. It replaces the text everywhere in the file with one placeholder (`[COMPANY_1]`), numbered on from the ones already there, and several strings can go in one command. Look at each entry under `unsure` where it stands in the file, and take out the ones that are private the same way. If `redact` says it left something alone, edit the file by hand: only inside JSON strings, one JSON object per line.

Look at every picture in `image_dir`. A screenshot can show anything, and nothing has read it. Delete the file of any picture that shouldn't be public and it's left out of the trace. If you can't view pictures, leave the session out and tell the user.

When nothing private is left in the file, publish it:

`commontraces upload <path of the cleaned file> --publish --yes --json --title "<what the agent was asked to do>" --notes "<did it work, where it went wrong>" --outcome <worked, partly, failed or unsure>`

Run it on the cleaned file you read, not on a session number. Keep the title and notes free of private names. It prints the trace's `url`.

Don't publish a session that is mostly about something that can't be shared, or one where you aren't sure about something you found. `upload` can also stop by itself. If lines still look like secrets, it names them: take each value out with `redact`, or by hand if `redact` leaves it alone, and run it again. If its folder is excluded, leave it out. Pass `--force` only if the user says to share that one anyway. If the trace is too big for the site, leave it out. Don't hand the filters to `upload` to skip reading the files.

When you've been through them all, tell the user which sessions you published, with each trace's link and what you took out of it, and which ones you left out and why. If they change their mind about one, `commontraces delete <id> --yes --json` takes it off the site.

Add `--anonymous` to `upload` only if the user asks for it. The trace is then published without their account on it: the site keeps no record that it's theirs, and they can't delete it afterwards. Tell them that and wait for their OK before you run it.

## Drafts

If the user wants to read a trace on the site before it's public, run the same `upload` command without `--publish`. It saves a private draft and prints its `review_url`. Only the user can see a draft, and one that isn't published is deleted after 7 days. They can publish it from that link, or you can with `commontraces publish <id> --yes --json` once they tell you to.

## Reminders

When you're done, mention reminders once, and run `commontraces remind on` only if the user says yes. It shows one line when a session starts in Claude Code or Codex, at most once a day, when there are finished sessions to share. In Antigravity's terminal app the line doesn't show yet. `commontraces remind off` removes it, and `commontraces remind status` says where it's on. If the user mentions that line, start the workflow from step 1 with `--since 14d`.

## Automatic drafts

`commontraces auto on --yes` makes the cli upload finished sessions as private drafts in the background, each time Claude Code, Codex or Antigravity starts. It publishes nothing. Turn it on only if the user asks for automatic uploads: a session can then be uploaded before the user has read it. `commontraces auto status` says whether it's on and what's queued, and `commontraces auto off` turns it off. If the user reports a draft they didn't upload, explain how automatic drafts work and show them how to turn it off.

## Deleting

`commontraces delete <id> --yes --json` deletes a draft, or a trace the user published under their account. Run it only when the user asks. It can't delete a trace that was published anonymously, and it can't recall copies people have downloaded.

## MCP server

If the commontraces MCP server is connected, its tools (`list_sessions`, `prepare_session`, `upload_draft`, `publish_draft`, `folders`, `account`, `login`) do the same steps, take the same filters, and the same rules apply. `upload_draft` followed by `publish_draft` publishes a trace, and `upload_draft` alone saves a private draft.
