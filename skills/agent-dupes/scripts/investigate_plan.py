#!/usr/bin/env python3
"""Investigation plan: what the agent should look at, ranked, with a cutoff.

Reads a session file and prints the unknown items worth investigating, in
token order: biggest first, until the given byte budget is used up. Also
prints the items that will NOT be examined, so the agent can report the gap.

Usage: investigate_plan.py <session.json> [--budget-bytes 200000]
"""

from __future__ import annotations

import argparse
import json
import os
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("session")
    parser.add_argument("--budget-bytes", type=int, default=200_000,
                        help="token budget expressed as bytes of context, "
                             "one path line costs roughly its length")
    args = parser.parse_args()

    with open(args.session, "r", encoding="utf-8") as fh:
        session = json.load(fh)

    facts = session.get("facts", {})
    proposals = session.get("proposals", [])
    known = set()
    for proposal in proposals:
        known.update(proposal.get("paths") or [])

    unknowns = []
    for path, fact in facts.items():
        if fact.get("kind") != "file" or fact.get("note") or fact.get("protected"):
            continue
        if not fact.get("sha256"):
            continue
        if fact.get("is_duplicate"):
            continue
        if path in known:
            continue
        unknowns.append((fact["size"], path))

    unknowns.sort(reverse=True)
    budget = args.budget_bytes
    plan, skipped = [], []
    used = 0
    for size, path in unknowns:
        cost = len(path) + 60
        if used + cost > budget:
            skipped.append((size, path))
            continue
        plan.append((size, path))
        used += cost

    print("INVESTIGATE (in this order, stop when done or out of budget):")
    for size, path in plan:
        print(f"  {size:>12}  {path}")
    print()
    print("DO NOT EXAMINE (too small to matter, report as unexamined):")
    total_skip = sum(size for size, _ in skipped)
    print(f"  {len(skipped)} items, {total_skip} bytes total")
    return 0


if __name__ == "__main__":
    sys.exit(main())
