# ADR 0001: Python, not Rust, and stdlib only

Date: 2026-12-24
Status: accepted

## Context

AgentDupes is the sibling of SafeDupes, which is a Rust workspace. The task
says "Not Rust" and "standard library only unless a dependency clearly earns
its place".

## Decision

Python 3.11+ with the standard library only. No runtime dependencies. Tests
use unittest. The swipe app is one self-contained HTML file with no build
step and no CDN.

## Why

1. The deliverable is a portable Agent Skill that any harness runs from a
   clone with one install command. A Python stdlib program runs anywhere
   python3 exists; a Rust build needs a toolchain; a pip install needs pip.
2. The risky parts (hash verification, atomic moves, manifests) are small and
   test-heavy, not performance-heavy. Scanner performance is bounded by disk
   IO, and the 1 MiB hashing chunk keeps it simple and fast enough.
3. The safety model earns trust from tests, not from the language. All eight
   safety evals run in CI in seconds.

## Consequences

- Slower than Rust on huge trees; acceptable for a sweep tool that stops at
  chosen roots. If it ever matters, the scanner is one module with a clean
  boundary.
- The os.link plus unlink publish pattern ports the SafeDupes approach
  directly and is fully testable in stdlib.

# ADR 0002: The agent proposal boundary is a validated JSON file

Date: 2026-12-24
Status: accepted

## Context

The LLM must be able to raise tiers and investigate unknowns, but everything
it says is untrusted. The gate needs one choke point.

## Decision

Agent proposals enter as a JSON array through `agentdupes gate`. Each
proposal is parsed by Proposal.from_json (strict), then gate_proposal checks:
paths must exist in the scan index (by path or realpath), protected paths are
rejected, in-use items are skipped, missing evidence forces Inspect, tiers
are clamped up to the floor. The executor accepts only ApprovedItem lists
produced by bind_decisions, which re-checks the gate and the proposal digest
at decision time.

## Why

One boundary, one validation, one audit trail (gate_log). Illegal states stay
unrepresentable: an executor input cannot exist without a matching approval.

## Consequences

- The agent cannot address a path the scanner never saw, even by accident.
- Anything the agent cannot explain lands at Inspect, never Safe.
- The report the gate prints shows accepted, raised and rejected proposals so
  the harness can surface rejections to the user.
