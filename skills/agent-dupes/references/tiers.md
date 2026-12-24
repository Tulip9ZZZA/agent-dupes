# The three tiers, in plain words

Shown on every card, in words and in color. Same words in the app, here, and
in every proposal.

| Tier | Meaning | In the app |
| --- | --- | --- |
| Safe | regenerates by itself, rule-verified | grouped cards, swipe a group, open the list |
| Caution | probably unwanted, but only the user knows | one card per item |
| Inspect | personal, unknown, or hard to get back | one card, evidence open, deliberate yes to approve |

Colors: Safe is Archive Blue `#3D5A80`, Caution is muted ochre `#A9713A`,
Inspect is Ink `#142821`. Signal Orange `#D95B2B` stays scarce: the keeper tab
on duplicates and the one main action.

## Hard floors, enforced in code, never by the model

Never proposed at all:

- OS and program directories on Linux, macOS and Windows
- keys and credentials: `.ssh`, `.gnupg`, keychains, `.env` and friends
- password vaults
- browser profiles, except their cache folders, which are fine
- AgentDupes' own data

Always at least Inspect:

- documents, photos, videos, audio, databases
- VM and disk images
- anything in a git repository with uncommitted or unpushed work, or whose
  state could not be verified
- anything cloud-synced
- anything the agent cannot explain with evidence

Skipped and reported:

- files in use (touched in the last minute) or changed while scanning
