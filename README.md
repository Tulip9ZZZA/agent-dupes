<a id="readme-top"></a>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/agent-dupes-lockup-dark.svg"/>
  <source media="(prefers-color-scheme: light)" srcset="assets/agent-dupes-lockup.svg"/>
  <img src="assets/agent-dupes-lockup.svg" alt="AgentDupes: You swipe. Code quarantines. Everything comes back." width="520"/>
</picture>

<p>An AI agent explains what is taking up disk space, you pick what goes by swiping, and Python code moves only what you approve into quarantine.</p>

<p>
  <a href="https://github.com/Tulip9ZZZA/agent-dupes/actions/workflows/ci.yml"><img src="https://github.com/Tulip9ZZZA/agent-dupes/actions/workflows/ci.yml/badge.svg" alt="CI status"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-3D5A80.svg" alt="MIT License"/></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B%20stdlib%20only-142821.svg" alt="Python 3.11+ stdlib only"/>
  <img src="https://img.shields.io/badge/Deletes%20Files-Never%20(Quarantine%20Only)-D95B2B.svg" alt="Quarantine Only"/>
</p>

<p>
  <a href="#install">Install</a>
  &middot;
  <a href="#say-clean-up-my-computer">Usage</a>
  &middot;
  <a href="#how-it-stays-safe">Safety</a>
  &middot;
  <a href="#limits">Limits</a>
  &middot;
  <a href="https://github.com/Tulip9ZZZA/agent-dupes/issues">Issues</a>
</p>

<img src="docs/screenshots/swipe.gif" alt="Swiping through AgentDupes cards, reviewing approved items, and moving them to quarantine" width="560"/>

</div>

<details>
  <summary>Table of contents</summary>
  <ol>
    <li><a href="#install">Install</a></li>
    <li><a href="#say-clean-up-my-computer">Say "clean up my computer"</a></li>
    <li><a href="#how-it-stays-safe">How it stays safe</a></li>
    <li><a href="#limits">Limits</a></li>
    <li><a href="#contributing">Contributing</a></li>
    <li><a href="#license">License</a></li>
  </ol>
</details>

## Install

You need Python 3.11 or newer. There are no third-party packages to install.

1. Clone the repo and keep the folder where it is (the installed launcher and skill symlinks point back to this checkout):

   ```bash
   git clone https://github.com/Tulip9ZZZA/agent-dupes.git
   cd agent-dupes
   ```

2. Run the installer (Linux and macOS, or Git Bash / WSL on Windows):

   ```bash
   ./install.sh
   ```

   `install.sh` creates the `agentdupes` launcher in `~/.local/bin`, symlinks `skills/agent-dupes` into `~/.agents/skills`, `~/.claude/skills`, `~/.codex/skills`, `~/.opencode/skills`, and `~/.cursor/skills`, and finishes by running `agentdupes smoke` on temporary fixture data.

3. If `~/.local/bin` is not on your `PATH`, add it (the installer prints the exact line if it is missing):

   ```bash
   export PATH="$HOME/.local/bin:$PATH"
   ```

To link the skill into one specific folder instead of all five, pass `--dir`:

```bash
./install.sh --dir ~/.claude/skills/agent-dupes
```

On Windows without Git Bash or WSL, run the CLI directly from the cloned folder with Python:

```powershell
python -m agentdupes.cli smoke
```

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Say "clean up my computer"

Once the skill is linked, open your agent harness and say:

> clean up my computer

The skill asks whether to start with `Downloads` or developer caches, and leaves the rest of your home folder alone unless you ask to widen the scan. Python scans the chosen folder, the agent explains what each item is, what happens if it goes, and how to get it back, and then the local swipe app opens in your browser.

- Swipe right (or press `Right`) to approve an item for quarantine, left to keep it, or up to decide later.
- Duplicate cards show both copies side by side with the keeper marked `KEEP`.
- `Inspect` items require a hold or a double press so a stray swipe cannot approve personal files.
- Nothing moves until you confirm on the review screen.
- After files move, the finish screen shows how much moved, reminds you that disk space is not free yet, gives you a Restore everything button, and prints the exact `agentdupes purge <batch id>` command for you to run yourself.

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

You can also run the full workflow from a terminal without any LLM:

```bash
agentdupes scan ~/Downloads --name first
agentdupes propose ~/.agentdupes/sessions/first.json
agentdupes serve ~/.agentdupes/sessions/first.json
agentdupes restore <batch id>
agentdupes purge <batch id>
agentdupes smoke
```

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## How it stays safe

The agent can suggest what a file is and raise its risk level, while Python code enforces the safety rules and executes every move. Every behavior below is covered by automated tests on fixture data:

- Approved files move to `~/.agentdupes/quarantine/YYYY-MM-DD/<token>_<name>`. Restore verifies the quarantined copy before moving it back and keeps both copies if a file already exists at the destination.
- A build or cache folder moves as one atomic rename after Python re-checks its entire tree against the scan. Any new, edited, or missing entry blocks the move. Symlinks, empty subfolders, and permissions stay intact, symlinks are never followed, and cross-filesystem folder moves are refused safely.
- Before the first move starts, the batch manifest is written atomically (`fsync` and rename) and updated after every move. If a run crashes halfway through, `agentdupes verify <batch id>` flags partial folders and `agentdupes restore <batch id>` puts everything back.
- Credentials, keys, vaults, browser profiles, system directories, and AgentDupes' own data are blocked in code. Build folders like `node_modules`, `target`, or `dist` only qualify as `Safe` when a project marker (`package.json`, `Cargo.toml`, etc.) sits nearby, and they drop to `Inspect` if they contain wallets, keys, or other floor-failing files.
- Every swipe binds to a specific proposal ID and digest. The swipe server listens on `127.0.0.1` only, checks the `Host` header and a per-session random token on every request (including Restore), and renders file names as plain text.
- Permanent deletion lives behind `agentdupes purge <batch id>`, which refuses non-interactive shells and requires typing `PURGE <batch id>` in your own terminal.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Limits

- An agent with an unrestricted shell can bypass any skill and run delete commands directly. Keep your harness approval prompts on and deny raw delete commands (see [SECURITY.md](SECURITY.md)).
- Windows support is best effort. Path checks cover Windows system folders and `.git` segments across both `/` and `\`, and locked files are skipped and reported, though primary testing targets Linux and macOS.
- Moving files into quarantine on the same drive does not free disk space until you run `agentdupes purge <batch id>` yourself.
- File names and paths go to your model provider whenever the agent reads scan output, unless your model runs locally. File contents are not sent by default, and secrets are never read.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Contributing

Before opening a pull request, run the test suite, the smoke test, and the installer syntax check:

```bash
python3 -m unittest discover -s tests
python3 -m agentdupes.cli smoke
bash -n install.sh
```

Never weaken a safety check or an existing test to make a change pass.

## License

Distributed under the MIT License. See [LICENSE](LICENSE) for details. Ported safety ideas credit [SafeDupes](https://github.com/Tulip9ZZZA/safedupes) (`safedupes-core`, MIT).

<p align="right">(<a href="#readme-top">back to top</a>)</p>
