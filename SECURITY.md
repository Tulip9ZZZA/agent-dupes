# Security Policy

AgentDupes is a filesystem tool that moves files, driven by an LLM agent.
That is a serious responsibility, so the safety promises are part of the
security surface.

## The honest threat statement

**An agent with an unrestricted shell can bypass any skill.** The SKILL.md
instructions are advice to the model, not a sandbox. A model that chooses to
run `rm -rf`, or is talked into it by a prompt injection inside a file name or
file content, can destroy data with or without AgentDupes installed. No amount
of skill text changes that.

What actually reduces this risk:

1. **Harness permission rules.** Deny delete commands at the harness level so
   the enforcement does not depend on the model's judgment. Recommended deny
   rules ship with the skill: `skills/agent-dupes/references/harness-deny-rules.md`.
2. **Keep approval prompts on.** If your harness asks before running commands,
   leave it that way. The swipe app is the human checkpoint for decisions; the
   harness prompt is the checkpoint for commands.
3. **The executor's own checks.** Even if a confused agent calls the executor,
   the executor only accepts approved items bound to gated proposals with
   matching digests, re-verifies every file right before moving, refuses
   protected paths by resolved components, never overwrites, and never
   elevates.

## What the code must always uphold

1. Quarantine only. No delete in the normal flow.
2. Pre-move verification (size, mtime, full digest) cannot be skipped by any flag.
3. An empty digest never matches anything.
4. Restore never overwrites: conflicts are reported and both files are kept.
5. Manifests are written durably (temp, fsync, atomic rename) before and after each move.
6. Protected paths are checked by path components after resolving symlinks.
7. Purge requires an interactive terminal and a typed phrase; the agent cannot run it.
8. The swipe server binds to 127.0.0.1, validates a per-session token and the
   Host header, and never renders scan data as HTML.

If you find behavior that breaks one of these, that is a security bug.

## Data sent to model providers

By default the agent reads scanner output, which contains file names, paths,
sizes and timestamps. That metadata goes to your model provider unless your
model runs locally. File contents are never read or sent unless you give
permission for that specific item, and secrets are never read. AgentDupes
never claims the whole flow is offline, because it is not when the model is a
cloud model.

## Scope

- In scope: the Python package, the swipe server, the executor, manifest
  handling, the CLI with untrusted paths, the agent proposal gate.
- Out of scope: hostile filesystems engineered to hang the scanner (still fix
  it, but as a robustness bug), and anything an unrestricted-shell agent does
  outside the executor.
