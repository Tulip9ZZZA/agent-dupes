<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/agent-dupes-lockup-dark.svg"/>
  <source media="(prefers-color-scheme: light)" srcset="assets/agent-dupes-lockup.svg"/>
  <img src="assets/agent-dupes-lockup.svg" alt="AgentDupes: You swipe. Code quarantines. Everything comes back." width="520"/>
</picture>

<p><strong>An AI agent explains what is taking up disk space; you decide by swiping, and Python code quarantines only what you approve.</strong></p>

<p>
  <a href="https://github.com/Tulip9ZZZA/agent-dupes/actions/workflows/ci.yml"><img src="https://github.com/Tulip9ZZZA/agent-dupes/actions/workflows/ci.yml/badge.svg" alt="CI status"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-3D5A80.svg" alt="MIT License"/></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B%20stdlib%20only-142821.svg" alt="Python 3.11+ stdlib only"/>
  <img src="https://img.shields.io/badge/Deletes%20Files-Never%20(Quarantine%20Only)-D95B2B.svg" alt="Quarantine Only"/>
</p>

<img src="docs/screenshots/swipe.gif" alt="Swiping through AgentDupes cards, reviewing approved items, and moving them to quarantine" width="560"/>

</div>

## Install

Requires Python 3.11 or newer. No third-party packages.

```bash
git clone https://github.com/Tulip9ZZZA/agent-dupes.git
cd agent-dupes
./install.sh
```

`install.sh` puts the `agentdupes` CLI in `~/.local/bin` and links the skill into any agent harness directory it finds (`~/.agents/skills`, `~/.claude/skills`, `~/.codex/skills`, `~/.opencode/skills`, `~/.cursor/skills`). Use `--dir` to choose a different skill folder.

## Say "clean up my computer"

In your agent harness, say:

> clean up my computer

The skill asks whether to start with Downloads or developer caches (never your whole home folder without asking), scans with Python, explains what each item is, what happens if it goes, and how to get it back, then opens the local swipe app.

- Swipe right (or press `Right`) to approve for quarantine, left to keep, up to decide later.
- Duplicates show both copies side by side with the keeper marked `KEEP`.
- `Inspect` items need a deliberate hold or double press before they can be approved.
- Nothing moves until you confirm on the review screen.
- The finish screen shows how much moved, reminds you that disk space is not free yet, offers a **Restore everything** button, and prints the exact `agentdupes purge <batch id>` command for you to run yourself.

<div align="center">
  <table>
    <tr>
      <td><img src="docs/screenshots/02-dupes-card.png" alt="Duplicate photo card with keeper marked" width="400"/></td>
      <td><img src="docs/screenshots/05-review.png" alt="Review screen before anything moves" width="400"/></td>
    </tr>
    <tr>
      <td><img src="docs/screenshots/06-confirmed.png" alt="Finish screen with Restore button and purge command" width="400"/></td>
      <td><img src="docs/screenshots/07-dark-caution.png" alt="Dark theme on a caution card" width="400"/></td>
    </tr>
  </table>
</div>

You can also run everything from a terminal without an LLM:

```bash
agentdupes scan ~/Downloads --name first
agentdupes propose ~/.agentdupes/sessions/first.json
agentdupes serve ~/.agentdupes/sessions/first.json
agentdupes restore <batch id>
agentdupes purge <batch id>    # interactive terminal only
agentdupes smoke               # end-to-end self test on fixture data
```

## How it stays safe

The LLM advises, code decides the safety floor, and you approve every move. Every guarantee below is enforced in Python and covered by automated tests on fixture data:

- **Quarantine only, restore always.** Approved items move to `~/.agentdupes/quarantine/YYYY-MM-DD/<token>_<name>`. Restore verifies the quarantined copy and never overwrites an existing file (conflicts keep both copies).
- **Exact, all-or-nothing folder moves.** A build or cache folder moves as a single atomic rename after verifying its full tree against the scan. New, changed, or missing files block the move. Symlinks, empty subfolders, and permissions are preserved, and symlinks are never followed. Cross-filesystem folder moves are refused safely.
- **Durable manifests and crash recovery.** The batch manifest is written atomically (`fsync` + rename) before moving and updated after each move. If a crash or failure interrupts a batch, `verify` flags partial folders and `restore` brings everything back cleanly.
- **Hard floors in code.** Credentials, keys, vaults, browser profiles, system directories, and AgentDupes' own files are never proposed. Build folders (`node_modules`, `target`, `dist`, etc.) are `Safe` only when project markers (`package.json`, `Cargo.toml`, etc.) sit nearby, and drop to `Inspect` if they contain wallets, keys, or floor-failing files. The agent can raise a risk tier, never lower it.
- **Digest-bound approvals and local-only server.** Every swipe binds to the exact proposal ID and digest. The swipe server listens on `127.0.0.1` only, checks the `Host` header and a per-session random token on every request (including Restore), and renders file names as plain text.
- **Human-only purge.** `agentdupes purge <batch id>` requires an interactive terminal and a typed confirmation (`PURGE <batch id>`). The agent never runs purge.

## Limits

- **Unrestricted shell bypass:** An agent with an unrestricted shell can bypass any skill and run delete commands directly. Keep your harness approval prompts on and deny raw delete commands (see [SECURITY.md](SECURITY.md)).
- **Windows is best effort:** Path checks cover Windows system folders and `.git` components across `/` and `\`, and locked files are skipped and reported. Primary development and testing target Linux and macOS.
- **Space is not free on quarantine:** Moving files into quarantine on the same drive does not free disk space until you run `agentdupes purge <batch id>` yourself.
- **Metadata privacy:** File names and paths are sent to your model provider if your agent reads the scan output, unless your model runs locally. File contents are never sent by default, and secrets are never read.

## License

MIT. See [LICENSE](LICENSE). Ported safety concepts credit [SafeDupes](https://github.com/Tulip9ZZZA/safedupes) (`safedupes-core`, MIT).
