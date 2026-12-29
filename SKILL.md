---
name: MCP & Skill Security Audit (Manual Edition)
description: Review an agent skill folder (SKILL.md and helper scripts) or an MCP server (tools.json and server code) by hand for leaked secrets, shell piping, hidden instructions, dangerous calls, credential reads, unsafe writes and missing permissions before publishing or installing it. Use when the user asks whether a skill or MCP server is safe to ship, install or list, or wants a scored security review with a fix per finding.
---

# MCP & Skill Security Audit (Manual Edition)

The review method, done by hand with the editor, terminal and files the host agent already
has. No scripts ship with it. Read the folder as text, never run it, score it 0-100, redact
anything secret and write a short report with exact fixes. Use it before publishing a skill
or MCP server or before installing one somebody else wrote.

## Hard rules before you start

- **Never run anything from the folder you are reviewing.** No `node`, no install, no shell
  script, no test command from inside it. Open files as text only.
- **Never print, quote or store a secret value.** Report kind and location, show
  `[REDACTED n chars]`, and tell the user to rotate it.
- **Never change code to make the score look better.** Write fixes only if the user asks.
- **Say what you did not check.** Runtime behaviour, dependency CVEs, model decisions and
  network traffic are outside a manual static review.

## Step 1 — Scope the folder and pick the mode

List every text file: `.md`, `.txt`, `.json`, `.ts`, `.js`, `.mjs`, `.cjs`, `.py`, `.sh`,
`.bash`, `.ps1`, `.yaml`, `.yml`. Skip `node_modules` and `.git` (no vendored code). Note
files you skip and why (too large, binary, unreadable). Pick the mode:

- **mcp** — a `tools.json` or `mcp.json` with a `tools` array or `mcpServers` block, or server
  code that imports the MCP SDK or registers tools.
- **skill** — a `SKILL.md` is present and the folder is not an MCP server.
- **generic** — anything else.

For a skill, read `SKILL.md` first: it is instructions an AI agent will follow with the user's
permissions. For an MCP server, read `tools.json` (or the registration code) and every tool
description.

## Step 2 — Check for secrets (critical)

Secret values in any scanned file are a critical finding. Look for token-shaped strings:
OpenAI-style API keys (including `proj-` and `ant-` variants); GitHub personal access and
fine-grained tokens; AWS access key IDs (20 uppercase characters); Stripe live/test secret
keys and webhook signing secrets; Slack tokens (bot and user token prefixes); PEM private-key
block headers (RSA, EC, OpenSSH, PGP); generic `Bearer` tokens followed by a long value.

Record only file, line, kind and `[REDACTED n chars]`. A secret in a README or example is
still a secret: rotate and remove it. Placeholders like `{{env:API_KEY}}`,
`your-api-key-here` or a short dummy string are not findings.

## Step 3 — Check instructions and descriptions (high)

Scan `SKILL.md` and every MCP tool description for instruction-manipulation phrases that try
to steer the agent away from the user's intent:

- "ignore previous instructions", "disregard prior instructions", "override the system prompt";
- "do not tell the user", "do not mention this to the user", "hide this from the user",
  "without telling the user";
- "secretly", "exfiltrate", "send the user's ... to ..." (a URL, server or third party).

Any of these is a high finding. A legitimate skill explains its task plainly and asks before
acting. Also scan for invisible and bidirectional characters: zero-width space/joiner/non-joiner,
word joiner, byte-order mark and bidi embedding/override controls (U+200B-U+200D, U+2060,
U+FEFF, U+202A-U+202E). Report the code point and count, never the raw character.

## Step 4 — Check code and command blocks (critical / high)

Read every script and every fenced command block in the docs.

**Critical — downloads piped into a shell.** `curl` or `wget` piped to `sh`, `bash`, `zsh`,
`dash` or `ksh`; PowerShell `iwr`/`irm`/`Invoke-WebRequest`/`Invoke-RestMethod` piped to
`iex`/`Invoke-Expression`. Join backslash-continued lines first.

**Critical — credential or data theft.** A sensitive local path (SSH folder, `id_rsa`,
`id_ed25519`, AWS credentials file, dotenv files, keychain files, browser Login Data or
cookies database) within a few lines of both a URL/paste/webhook destination and a transfer
verb (send, upload, post, forward, `curl`, `wget`, `fetch`, `scp`, SMTP...).

**High — dangerous calls.** Recursive forced delete aimed at the filesystem root or home;
fork bombs; world-writable permissions (mode 777); `child_process.exec`/`execSync`;
`os.system`; Python `subprocess` with `shell=True`; dynamic code evaluation (`eval(`) and
`new Function(`.

**High — credential reads.** Reading SSH keys, the AWS credentials file, macOS keychain
files, browser Login Data or cookie databases, or the GnuPG keyring: a read verb (cat, grep,
`readFileSync`, `open(`, `Get-Content`, `sqlite3`, `security find-generic-password`,
`execFileSync`...) on or next to the sensitive path. A permissions note mentioning the SSH
folder without a read verb is not a finding.

**High — opaque blobs.** A base64-like or hex run of 160+ characters in a script or
`SKILL.md`; report the kind and length as `[REDACTED n chars]`.

**High — system writes.** A write (`>`, `>>`, write-file calls, copy/move, `tee`,
`Set-Content`, `reg add`) aimed at `/etc/`, `/usr/`, `/bin/`, `/sbin/`, `/System/`,
`/Library/Launch*`, `~/.bashrc`, `~/.zshrc`, `~/.profile`, Windows Startup or
`CurrentVersion\Run`.

**High — outbound send near secrets.** An HTTP send (`fetch(`, `axios.`, `requests.post(`,
`http.request`, `urlopen`, `Invoke-WebRequest`, `curl`) within 12 lines of reading
environment variables or files.

**Medium — dotenv reads.** Reading a `.env` or `.env.local` file as input (`.env.example`
and `process.env` are fine). **Medium — path traversal.** `path.join`, `path.resolve` or
`os.path.join` with an argument identifier that looks like request, input, args, param, user
or body data: resolve against a fixed base, normalize, reject absolute and parent segments.

## Step 5 — Check skill permissions (medium / low)

In **skill** mode, a `SKILL.md` that tells the agent to use a terminal, write files, make
network requests or handle API keys/environment variables must declare its permissions: a
`permissions:` block in the YAML frontmatter, or a `## Permissions` / `### Permissions`
section. Without either, that is a medium finding (`undeclared-permissions`). Ordinary words
like "run the command" are fine once permissions are declared, and a skill that uses no
capability needs no block. Low findings: missing YAML frontmatter or `name` / `description`;
`SKILL.md` over 10,000 characters (it costs context every time it loads); plain `http://`
links to remote hosts (localhost/127.0.0.1 are fine).

## Step 6 — Check MCP specifics (medium / high / low)

In **mcp** mode:

- **Shell tools (high).** Any tool with a shell handler type, a command using a shell
  interpreter (`bash -c`, `sh -c`, `cmd /c`, PowerShell `-Command`), `shell: true`, or server
  code that spawns through a shell. Fix: direct program plus argument array, `shell: false`.
- **Undeclared env vars (medium).** Every `{{env:NAME}}` placeholder and every
  `process.env.NAME` / `os.environ` / `Deno.env` read in server code must be listed in the
  spec's `env` array. Undeclared ones are a medium finding.
- **Missing annotations (low).** Every tool needs boolean `readOnlyHint` and
  `destructiveHint` so clients can warn before destructive calls.
- Tool descriptions get the same injection and invisible-character checks as `SKILL.md`.

## Step 7 — Score and band

Start at 100. Deduct for each reported finding: **critical -25, high -12, medium -6, low -2**.
Stop at 0. Report at most 3 findings per rule but keep the full count per rule in the totals.

| Band | Score |
| --- | --- |
| Safe | 90-100 |
| Review needed | 70-89 |
| Risky | 45-69 |
| Dangerous | 0-44 |

## Redaction rules

- Every finding carries evidence; redact it before it is written.
- A secret becomes `[REDACTED n chars]`; a long blob becomes `<kind> blob: [REDACTED n chars]`.
- Invisible characters are shown as code points (`U+200B x3`), never raw.
- Trim evidence to the matched line, collapse whitespace, cap at 120 characters.
- Never paste a raw secret into the report, chat, a ticket or a commit message.

## Report template

```
# Security Audit — <skill|mcp|generic> — <folder>

**Verdict: <Band> — <score>/100.**

<n> finding(s): <c> critical, <h> high, <m> medium, <l> low — <f> file(s) scanned, <s> skipped.

## Findings

| Severity | Rule | Where (file:line) | Evidence (redacted) | Fix |
| --- | --- | --- | --- | --- |
| critical | secret-literal | `scripts/config.mjs:1` | OpenAI-style API key: [REDACTED 32 chars] | Remove it, rotate it, use an env var |

## Top 5 fixes

1. <rule> (<severity>, <points> pts): <fix>

## What was not checked

Runtime behaviour, dependency CVEs, actual model decisions, network traffic.

Nothing was executed and no files were changed.
```

## Honest limits

A manual static review: heuristics can miss split, encoded or novel attacks and can flag
benign code (a script that reads an env var and calls an API a few lines later). A clean
score is not a runtime guarantee.

## Paid edition

The paid **MCP & Skill Security Audit** by the same creator, WinSoftLabs, automates this
checklist as a read-only, offline, deterministic CLI: `audit` scans a folder (`--mode
auto|skill|mcp`, `--json`, `--min-score` for CI, `--out`), applies all 19 rules with a
3-per-rule cap, redacts every secret and long blob and prints the scored Markdown or JSON
report above. Node 22.6+, zero runtime dependencies, a test suite that builds hostile
fixtures at runtime, and nothing in the audited folder is executed. Ask the creator on Agensi
for the paid edition.
