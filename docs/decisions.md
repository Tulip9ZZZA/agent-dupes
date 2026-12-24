# Decision log

One entry per decision that is hard to undo or easy to get wrong. Newest last.

## 2026-12-24: One orchestrator, no second workflow framework

pstack is not installed, so poteto-mode does not apply. Harness2 (uploaded as
a reference) is an eval-harness benchmark framework for Propose, Probe,
Compose recursion. Stacking it here would be exactly the second workflow
framework the task forbids. It stays out.

## 2026-12-24: Port from SafeDupes, do not wrap it

SafeDupes core safety ideas (pre-move re-verification, hardlink plus unlink
publishing, fsynced atomic manifests, conflict-safe restore) are ported as
Python with tests, not linked or wrapped, because SafeDupes is Rust and the
task forbids Rust. The MIT license notice is preserved in LICENSE for
anything ported.

## 2026-12-24: Python 3.11+ standard library only

- No runtime dependency. The skill must install on any harness with nothing
  but python3. pip does not exist everywhere; a dependency would break the
  one-command install promise.
- The swipe app is one HTML file with no CDN and no build step, for the same
  reason.
- Tests use unittest, not pytest, so even the dev dependency list is empty.
- ADR-0002 records this.

## 2026-12-24: Tier floors live in code, not in prompts

The gate clamps agent tiers up and rejects protected paths outright. Prompt
text tells the model the rules, but prompts are advice; only the gate is
enforcement. Eval 6 proves the gate rejects an LLM response that calls a
protected path safe.

## 2026-12-24: Proposals are pinned by content digest

A Decision stores the digest of the proposal as the user saw it. If any claim
on the proposal changes afterwards, the digest no longer matches and the
decision is refused at binding time. This turned an altered-proposal attack
into a refused input, not a silent approval.

## 2026-12-24: Manifest updated after every single move

Writing the manifest once per batch leaves a crash window where moved files
are unknown. Updating after each move makes the manifest describe reality at
every instant, which is what makes kill-mid-batch restorable. Eval 8 covers it.

## 2026-12-24: Purge is interactive only

The agent never runs purge. The CLI checks `sys.stdin.isatty()` and refuses
otherwise, plus requires typing `PURGE <batch id>`. An agent shell is a pipe,
so the check is structural, not behavioral.

## 2026-12-24: Duplicate grouping excludes in-use files and .git internals

Two bugs found during the browser demo, both turned into tests:

1. The swipe card for a duplicate picked its keeper from a different duplicate
   group. Fixed by filtering the keeper search to the same content digest;
   regression test asserts one group per card.
2. `.git` internals showed up as duplicate cards. Git internals belong to the
   repository and are never proposed. Regression test asserts no proposed path
   contains a .git component.

## 2026-12-24: --json works before or after the subcommand

Agents guess flag positions. The CLI accepts both; the parent parser trick
with a separate dest makes argparse behave.

## 2026-12-24: Swipe prototype choice is left to the user

Two prototypes exist under docs/prototypes: A deck (implemented as the real
app) and B list rail (static). The user picks; porting B is a contained
change to card rendering only, decisions and executor are untouched.

## 2026-12-24: Screenshots are taken from the real app on fixture data

Every screenshot in docs/screenshots came from the running server against the
fixture home: the inspect card, duplicate card with keeper tab, caution card,
group card, review screen, confirmed screen, dark theme, and both prototypes.
No mockups.

## 2026-12-24: v0.2 review fixes, one failing test each

All six P0 data safety findings, all four P1 product gaps and the P2 proof
work are fixed in order, each with a failing test shown first. The review
regression suite lives in tests/test_review.py, one class per finding.

## 2026-12-24: 100k file scan measured before any optimizing

The review asked for numbers first. benchmarks/benchmark_scan.py generates
100,010 files (rule matched caches, build output, package store, 30k unique
unknown files, one duplicate group) in a temp directory and measures the
pipeline. Result of the recorded run (docs/benchmarks/scan-100k.json):

- scan: 68.5 s with tracemalloc attached; 12.9 s in an uninstrumented run,
  so real scan time is about 13 s and the instrumented number is roughly
  five times inflated by the tracer itself
- propose: 7.8 s to 10.7 s across runs
- peak Python heap during the scan: 93.4 MB; process RSS afterwards
  about 250 MB
- session file on disk: 92.9 MB to 102.7 MB (JSON, indent 2, one entry per
  fact, which is 100,026 facts)
- 701 proposals built, 1 unexamined aggregate entry (30k unknown files
  under 1 MiB collapse into one honest aggregate line)

No optimizing was done in this step. The two candidates worth a look later,
in this order: the session JSON size (indent 2 plus full facts is what makes
92 MB) and the propose pass re-running the classifier per fact inside the
gate on very large duplicate proposals. Both are measured, neither is
urgent for a real home, where a scan covers a chosen root and not the
whole disk.

## 2026-12-24: P3 status: one sentence flow and folders as one item shipped

P3-15 (agentdupes run, the one sentence flow) is done with an end to end
test over real HTTP. P3-16 (folders as one item) started as an experiment
that was saved as docs/p3-16-wip.patch when its six tests failed. The root
cause turned out to be one line: bind_decisions computed folder_root but
never passed it into ApprovedItem, so the executor's all or nothing folder
verification, the pruning and the folder restore never engaged. With the
field wired, all six tests pass, plus a seventh: a too large to hash file
inside a build folder travels with the folder (bind hashes it before the
move) and the folder is shown at Inspect, because nothing proves that one
unhashed member regenerates. Nothing inside a claimed folder can vanish.
The safety layers were not touched: the gate floors, the per file
re-verification and the keeper checks keep their exact semantics, and the
review harness still proves a Safe group card cannot reach a hidden
Inspect folder. P3-17 (deeper investigation), P3-18 (plain words
everywhere) and P3-19 (honest finish screen) remain, in that order.
