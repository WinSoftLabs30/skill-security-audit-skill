# MCP & Skill Security Audit — manual edition

[![skills.sh](https://skills.sh/b/WinSoftLabs30/skill-security-audit-skill)](https://skills.sh/WinSoftLabs30/skill-security-audit-skill)


Free agent skill. Review an agent skill folder or an MCP server **by hand** before you
publish or install it: leaked secrets, shell piping, hidden instructions, dangerous calls,
credential reads, unsafe writes and missing permissions.

You are about to list a skill on a marketplace, push an MCP server to GitHub or install
someone else's skill into your agent. It is a few files of plain text that an AI agent will
trust and run with your permissions. This skill turns your agent into a careful reviewer: it
reads the folder as text, never executes it, redacts anything secret, scores the result 0-100
and writes a short report with one exact fix per finding.

## What it does

1. Scopes the folder and picks the mode: `mcp` (tools.json / mcp.json / MCP server code),
   `skill` (SKILL.md present) or `generic`, ignoring `node_modules` and `.git`.
2. Checks for token-shaped secrets (OpenAI-style keys, GitHub tokens, AWS access keys,
   Stripe keys, Slack tokens, private-key block headers, generic bearer tokens) and reports
   them only as `[REDACTED n chars]`.
3. Scans SKILL.md and tool descriptions for instruction-manipulation phrases and invisible
   or bidirectional characters (reported as code points).
4. Audits scripts and command blocks for downloads piped into shells, sensitive paths paired
   with a URL and transfer verb, dangerous calls, credential reads, opaque long blobs, system
   writes and outbound sends near env or file reads.
5. Checks skill permissions: a SKILL.md that uses terminal, file-write, network or API-key
   access must declare a `permissions:` block or a `## Permissions` section.
6. Checks MCP specifics: shell tools, undeclared `{{env:NAME}}` variables, missing tool
   annotations, and path joins that mix in request-like user input.
7. Scores the folder and writes a report: verdict, counts, findings table, top fixes and
   an honest "what was not checked" section.

## Scoring at a glance

- Start at 100; deduct **critical -25, high -12, medium -6, low -2**; floor 0.
- **Safe** 90+, **Review needed** 70+, **Risky** 45+, **Dangerous** under 45.
- Critical: secret literal, download piped to shell, credential path sent to a URL/paste.
- High: manipulation phrases, invisible characters, dangerous calls, credential reads,
  opaque blobs, MCP shell tools, system/startup writes, outbound send near env/file reads.
- Medium: undeclared skill permissions, dotenv reads, undeclared MCP env vars, path joins
  with user-like input.
- Low: missing frontmatter, SKILL.md over 10,000 characters, plain `http://` remote links,
  MCP tools missing `readOnlyHint` / `destructiveHint`.

## Install

```
npx skills add WinSoftLabs30/skill-security-audit-skill
```

Copy `SKILL.md` into your agent's skills folder, or install it from the Agensi listing.
It is one Markdown file with no scripts and no dependencies.

## Use

Ask your agent to review a skill or MCP folder, for example: "Audit the skill in
`skills/my-skill` before I publish it." The agent reads the files, applies the checklist,
redacts secrets, scores the folder and returns the report template. If the folder is an MCP
server, point it at `tools.json` and the server code.

## Manual vs paid

| | Manual edition (this skill) | Paid edition: MCP & Skill Security Audit |
| --- | --- | --- |
| Form | Markdown checklist the agent follows | Zero-dependency Node 22.6+ CLI |
| Rules | Same 19 checks, done by hand | All 19 rules, automated, deterministic |
| Score and report | Agent writes the report | `score` + Markdown/JSON report, `--out` |
| CI gate | no | `--min-score 90` exits 2 below the line |
| Secret redaction | Agent must follow the rules | Enforced in code: `[REDACTED n chars]` |
| Tests | none | 121 tests, strict TypeScript clean |

The paid **MCP & Skill Security Audit** CLI by the same creator, WinSoftLabs, is the same
review automated: `audit --dir <folder> [--mode auto|skill|mcp] [--json] [--min-score 90]
[--out report.md]`, read-only, offline, never executing the folder it audits. It is available
on Agensi from the same creator.

Paid edition on Agensi: [MCP & Skill Security Audit](https://www.agensi.io/r/WINSOFTLABS30?to=/skills/mcp-skill-security-audit-before-you-publish).

## Honest limits

- This is a manual static review. It cannot prove runtime safety, check dependency CVEs,
  simulate model decisions or inspect network traffic.
- Heuristics can miss split, encoded or novel attacks and can flag benign code.
- A clean score is a starting point for shipping, not a guarantee.

## License

MIT No Attribution — see `LICENSE`. Copyright 2026 WinSoftLabs.
