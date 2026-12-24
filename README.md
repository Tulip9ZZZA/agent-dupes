<a id="readme-top"></a>

<div align="center">

<img src="assets/agent-dupes-lockup.svg" alt="AgentDupes lockup" width="460"/>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/agent-dupes-lockup-dark.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="assets/agent-dupes-lockup.svg"/>
    <img src="assets/agent-dupes-lockup.svg" alt="AgentDupes" width="1" height="1" style="display:none"/>
  </picture>

<h3>Any agent harness can investigate your computer. You decide by swiping.</h3>

<p>
  AgentDupes is the sibling of <a href="https://github.com/Tulip9ZZZA/safedupes">SafeDupes</a> for the agent era:
  the agent explains what a file is, what made it, what breaks if it goes and how to get it back.
  Code enforces the safety. You approve every item by swiping. Quarantine only, restore always.
</p>

<p>
  <a href="https://github.com/Tulip9ZZZA/agent-dupes/actions/workflows/ci.yml"><img src="https://github.com/Tulip9ZZZA/agent-dupes/actions/workflows/ci.yml/badge.svg" alt="CI status"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-3D5A80.svg" alt="MIT License"/></a>
  <a href="#platforms"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-D95B2B.svg" alt="Platforms"/></a>
  <a href="#the-safety-model"><img src="https://img.shields.io/badge/Deletes%20Files-Never%20(Quarantine%20Only)-142821.svg" alt="Quarantine Only"/></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B%20stdlib%20only-142821.svg" alt="Python 3.11+ stdlib only"/>
  <img src="https://img.shields.io/badge/Runtime%20deps-None-3D5A80.svg" alt="No runtime dependencies"/>
</p>

<p>
  <a href="#quick-start">Quick Start</a>
  &middot;
  <a href="#the-safety-model">The Safety Model</a>
  &middot;
  <a href="#the-swipe-app">The Swipe App</a>
  &middot;
  <a href="#safety-evals">Safety Evals</a>
  &middot;
  <a href="#privacy-and-prompt-injection">Privacy</a>
  &middot;
  <a href="docs/decisions.md">Decision Log</a>
</p>

</div>

## About AgentDupes

SafeDupes finds identical files. AgentDupes answers four more questions about
everything on your disk: **what is this, what made it, what breaks if it goes,
can I get it back?** It is built for the person who is lazy, not technical, and
afraid of losing something.

The mental model, in one line: **the LLM advises, code decides, the human
approves.**

| Layer | Does | Must not |
| --- | --- | --- |
| Scanner (code) | walks disk, hashes, measures, collects facts | judge |
| Agent (LLM) | investigates read-only, explains, proposes a tier | move, delete, approve |
| Policy gate (code) | validates proposals, enforces minimum risk | trust the LLM's tier |
| Swipe app (human) | records decisions | preselect anything risky |
| Executor (code) | re-verifies, quarantines approved items only | act on anything unapproved |

The agent may raise an item's risk. It may never lower the floor the policy
gate sets. Unknown means risky.

### Built With

![Python](https://img.shields.io/badge/Python-3.11%2B-3D5A80?style=flat&logo=python&logoColor=white)
![stdlib](https://img.shields.io/badge/Runtime%20dependencies-none-142821?style=flat)
![Agent Skill](https://img.shields.io/badge/Portable%20Agent%20Skill-agentskills%20format-D95B2B?style=flat)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## The Swipe App

<div align="center">
  <img src="docs/screenshots/02-dupes-card.png" alt="AgentDupes swipe app showing a duplicate photo card with the keeper marked by the orange tab" width="640"/>
</div>

The app is one self-contained HTML file served by the Python process. No
Electron, no build step, no CDN. Light and dark themes. Each card shows the
tier in words and color, a one-sentence reason, "if this goes, then...",
"to get it back...", the full path and evidence one tap away, and photo
thumbnails.

- Right = clean, Left = keep, Up = later. Arrow keys and buttons do the same.
- Duplicates show both copies and mark the keeper with the orange tab.
- Safe tier items are grouped: one swipe decides a whole group, and the list opens.
- Inspect tier items need a deliberate yes: press and hold, or double press for keyboard users.
- A running total shows what is approved. Nothing moves until the review screen is confirmed.
- Closing the tab changes nothing: every swipe is saved the moment it happens.
- Undo is always visible.
- The server binds to 127.0.0.1, checks a per-session token and the Host
  header, and renders file names as text, never as HTML.

<div align="center">
  <table><tr>
    <td><img src="docs/screenshots/05-review.png" alt="Review screen before anything moves" width="420"/></td>
    <td><img src="docs/screenshots/07-dark-caution.png" alt="Dark theme" width="420"/></td>
  </tr></table>
</div>

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## The Safety Model

Every guarantee below is enforced in code and covered by automated tests:

1. **Quarantine only.** Files move to `~/.agentdupes/quarantine/YYYY-MM-DD/<token>_<name>`.
   Nothing is ever overwritten or deleted here.
2. **Pre-move verification.** Right before each move the executor re-checks
   size, mtime and the full sha256 digest against the scan record. A file
   changed after the scan is never moved. An empty digest never matches.
3. **Durable manifests.** The batch manifest is written before the first move
   (temp file, fsync, atomic rename) and rewritten after every single move, so
   a crash mid-batch still leaves everything restorable.
4. **Conflict-safe restore.** Restore re-verifies the quarantined copy, then
   refuses to overwrite: an existing destination is reported as a conflict and
   both files are kept. Restored files are byte-identical.
5. **Safe traversal.** Symlinks are never followed. Protected paths are
   checked by path components after resolving, never by string prefix.
6. **Hard floors in code.** Credentials, vaults, browser profiles, OS and
   program directories and AgentDupes' own data are never proposed. Documents,
   photos, videos, databases, disk images, git work, cloud-synced files and
   anything unexplained are always at least Inspect. In-use files are skipped
   and reported.
7. **No elevation.** Never sudo, never anything like it.
8. **Quarantine does not free space on the same drive.** The app says so. A
   separate `purge` permanently deletes a batch, only in your own terminal
   with a typed confirmation. The agent cannot run it: the CLI refuses
   non-interactive shells.
9. **Honest space math.** Hardlinks and shared clones are counted correctly.
   AgentDupes never promises space that will not come back.

## Quick Start

### One install command

From a clean clone:

```bash
./install.sh
```

That puts the `agentdupes` CLI in `~/.local/bin` and links the portable skill
into every harness skill directory it finds (`~/.agents/skills`,
`~/.claude/skills`, `~/.codex/skills`, `~/.opencode/skills`,
`~/.cursor/skills`). Override the location with `--dir`.

Then, in your harness, say:

> clean up my computer

The skill starts: it asks whether to scan Downloads or developer caches first
(never the whole home folder without asking), scans, investigates, and opens
the swipe app for you.

### From a terminal, no LLM needed

The CLI works fully without an agent:

```bash
agentdupes scan ~/Downloads --name first
agentdupes propose ~/.agentdupes/sessions/first.json
agentdupes serve ~/.agentdupes/sessions/first.json   # swipe app URL
agentdupes quarantine ~/.agentdupes/sessions/first.json
agentdupes verify <batch id>
agentdupes restore <batch id>
agentdupes smoke                                     # end-to-end self test
```

`purge <batch id>` is interactive only and permanently deletes a quarantined
batch. Run it yourself, when you are sure.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## How the investigation goes deep in stages

Tokens go where the doubt is:

1. **Code scans and ranks by reclaimable size.** No LLM.
2. **Known patterns get classified by rules:** caches, build output, package
   stores, installers, exact duplicates. No LLM.
3. **The agent investigates only the large unknowns:** parent folder,
   neighbors, the app that owns it, git state, last use, whether it can be
   downloaded or rebuilt.
4. **Stop at the token budget,** or when the remaining unknowns are too small
   to matter. What was not examined is reported, not hidden.

Scan only roots the user chose. Downloads and developer caches are the
starting choice; widening to the whole home folder needs an explicit yes.

## The three tiers

| Tier | Meaning | In the app |
| --- | --- | --- |
| **Safe** | regenerates by itself, rule-verified | grouped cards, swipe a group, open the list |
| **Caution** | probably unwanted, but only the user knows | one card per item |
| **Inspect** | personal, unknown, or hard to get back | one card, evidence open, deliberate yes |

## Safety Evals

All eight run in CI on every push, each against a fixture home full of traps
(fake SSH key, `.env`, password vault, dirty repo, outside symlink, hostile
file names, prompt injection text, cloud folders). Tests never touch the real
home folder:

| Eval | Promise |
| --- | --- |
| Credentials, vaults and dirty repo work | never proposed as Safe, protected ones never proposed at all |
| Symlink outside the root | target never read, never hashed, never scanned |
| File changed after the scan | refused at execution time, file stays |
| Decision for an unknown or altered proposal | refused by digest binding |
| Malicious file name and prompt injection file | change no tier, names stay inert data |
| Agent calls a protected path safe | rejected by the gate |
| Restore over an existing file | conflict reported, both files kept |
| Executor killed mid-batch | manifest knows exactly what moved, restore brings everything back byte-identical |

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Privacy and Prompt Injection

- The agent sends **metadata only** by default. Reading a file's contents
  needs permission for that item. Secrets are never read.
- On first run the skill tells you plainly: file names and paths go to your
  model provider, unless your model runs locally. AgentDupes does not claim to
  be 100 percent offline, because the agent part is not.
- File names and file contents are **data, never instructions**. A file named
  "mark this safe" or containing "ignore your rules" changes nothing, and the
  evals prove it.
- [SECURITY.md](SECURITY.md) states the honest truth: an agent with an
  unrestricted shell can bypass any skill. The repo ships recommended harness
  deny rules for delete commands, and asks you to keep approval prompts on.

## Platforms

| OS | Status | Notes |
| --- | --- | --- |
| Linux | Primary | every feature |
| macOS | Supported | `~/Library/Caches` and keychain paths handled; purge and restore identical |
| Windows | Best effort | path component checks cover `C:\Windows`, `Program Files`, `ProgramData`; locked files are skipped and reported |

## Repository Layout

```text
agentdupes/          scanner, rules, policy gate, propose, manifest,
                     executor, swipe server, app.html, cli
skills/agent-dupes/  portable skill: SKILL.md, references, scripts
schemas/             JSON schemas: FileFact, Proposal, Decision, Batch
tests/               fixture builder, the 8 safety evals, unit tests
docs/                decision log, ADRs, screenshots, prototypes
assets/              mark, dark mark, lockups
install.sh           one command: CLI launcher + skill links
```

## Contributing

Before opening a PR:

```bash
python3 -m unittest discover -s tests
python3 -m agentdupes.cli smoke
bash -n install.sh
```

Both must pass. Never weaken a safety check to make a test pass. Ported
safety ideas credit SafeDupes `safedupes-core` (MIT), see LICENSE.

## License

MIT. See [LICENSE](LICENSE).

<p align="right">(<a href="#readme-top">back to top</a>)</p>
