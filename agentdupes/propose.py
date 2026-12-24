"""Proposal building and the agent boundary.

Stage 1 and 2 run with no LLM: rules produce proposals for caches, build
output, package stores, installers and exact duplicates. Unknown files are
collected for the agent to investigate (stage 3) or reported as unexamined.

Agent proposals enter here as JSON, pass through the policy gate, and come
out with their tier clamped to the floor. The gate can raise and reject,
never lower.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone

from .policy import gate_proposal, honest_reclaim_bytes
from .rules import (
    CARD_MIN_BYTES,
    FOLDER_COMPONENTS,
    build_has_project_marker,
    UNKNOWN_BUDGET_BYTES,
    UNKNOWN_INVESTIGATE_BYTES,
    classify,
)
from .scanner import TOO_LARGE_NOTE
from .types import (
    CAUTION,
    INSPECT,
    SAFE,
    Proposal,
    ScanSession,
    max_tier,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")



def _in_git_dir(path: str) -> bool:
    return any(part.lower() == ".git" for part in path.replace("\\", "/").split("/"))


def _proposal_id(prefix: str, paths: list[str]) -> str:
    blob = "\n".join(sorted(paths)).encode("utf-8")
    return f"{prefix}-{hashlib.sha256(blob).hexdigest()[:10]}"


def _folder_proposals(session: ScanSession) -> tuple[list[Proposal], set[str]]:
    """Propose well known build folders as ONE item each (P3-16).

    The card shows a total size and a file count instead of thousands of
    files. Returns the proposals plus the set of folder roots, so the
    file loop below skips everything inside them. Nesting claims the
    outermost folder only. Empty folders propose nothing.
    """
    dirs = [p for p, f in session.facts.items()
            if f.kind == "dir" and not f.protected and not f.note
            and os.path.basename(p).lower() in FOLDER_COMPONENTS]
    dirs.sort(key=len)  # outermost first
    claimed: set[str] = set()
    proposals: list[Proposal] = []
    for d in dirs:
        prefix = d.rstrip(os.sep) + os.sep
        if any(c.startswith(prefix) for c in claimed) \
                or any(d.startswith(c.rstrip(os.sep) + os.sep) for c in claimed):
            continue
        files = [p for p, f in session.facts.items()
                 if p.startswith(prefix)
                 and f.kind == "file"
                 and (not f.note or f.note == TOO_LARGE_NOTE)
                 and not _in_git_dir(p)]
        if not files:
            continue
        claimed.add(d)
        total = sum(session.facts[p].size for p in files)
        has_marker = build_has_project_marker(d, session, FOLDER_COMPONENTS, 2)
        reason = (
            f"build folder: {os.path.basename(d)}, {len(files)} files, "
            "produced again by the next install or build"
            if has_marker else
            f"folder named {os.path.basename(d)} ({len(files)} files) with no "
            "project file nearby, inspect before moving"
        )
        proposals.append(Proposal(
            id=_proposal_id("F", [d]),
            item_ids=files,
            paths=[d],
            category="build-output",
            tier=SAFE if has_marker else INSPECT,
            reason=reason,
            evidence=[f"{len(files)} files, {total} bytes in one folder",
                      "moved as one thing, every file verified first",
                      "restored as the whole folder"],
            what_breaks="the next build or install of that project runs from scratch",
            how_to_restore="restore the batch and the folder comes back as it was",
            source="rules",
            group="builds",
        ))
    return proposals, claimed


def build_proposals(session: ScanSession) -> list[Proposal]:
    """Rule based proposals, plus the unknown bucket for the agent.

    Every returned proposal has passed the gate already, because rules are
    subject to the same floors as the agent.
    """
    proposals: list[Proposal] = []
    unknown_large: list[str] = []
    unknown_small: list[str] = []
    tiny: list[str] = []

    # Folders first: a whole build folder is one item, and the files
    # inside it are covered by that item instead of their own cards.
    folder_proposals, folder_roots = _folder_proposals(session)
    proposals.extend(folder_proposals)

    def inside_folder(path: str) -> bool:
        return any(path.startswith(r.rstrip(os.sep) + os.sep)
                   for r in folder_roots)

    for path, fact in sorted(session.facts.items()):
        if fact.kind != "file" or fact.protected:
            continue
        if inside_folder(path) and (not fact.note or fact.note == TOO_LARGE_NOTE):
            # Everything inside a proposed folder travels with the folder,
            # including too large to hash files (bind hashes them before
            # the move). Other notes fall through to the normal handling
            # so they are never silently swallowed by the folder claim.
            continue
        if fact.note and fact.note != TOO_LARGE_NOTE:
            continue  # modified during scan, unreadable: reported, not carded
        if not fact.sha256:
            if fact.note == TOO_LARGE_NOTE:
                # Above the hash limit and unique in size, so nothing was
                # hashed yet. Listed as one Inspect card each; the digest
                # is computed if the item is ever about to move.
                unknown_large.append(path)
            continue
        if _in_git_dir(path):
            continue  # git internals belong to the repository, never junk

        if fact.is_duplicate:
            continue  # handled after the loop with keeper logic

        entry = classify(fact, session)
        if entry is not None:
            proposal = _rule_proposal(entry, fact, path)
            if proposal is not None:
                proposals.append(proposal)
            continue

        if fact.size >= UNKNOWN_INVESTIGATE_BYTES:
            unknown_large.append(path)
        elif fact.size >= CARD_MIN_BYTES:
            unknown_small.append(path)
        else:
            # Too small to matter: never carded, but reported.
            tiny.append(path)

    # Exact duplicate groups: keeper is the oldest mtime, ties go to the
    # shortest path. Non-keepers are proposed Safe, keeper is marked.
    proposals.extend(_duplicate_proposals(session))

    # Unknown large files: one card each, Inspect, queued for the agent.
    for path in unknown_large:
        fact = session.facts[path]
        evidence = [f"{fact.size} bytes, type {fact.file_type or 'unknown'}"]
        if fact.note == TOO_LARGE_NOTE:
            evidence.append("too large to hash during the scan, the digest "
                            "is verified right before any move")
        proposal = Proposal(
            id=_proposal_id("U", [path]),
            item_ids=[path],
            paths=[path],
            category="unknown-large",
            tier=INSPECT,
            reason="large file no rule can explain, worth a look before deciding",
            evidence=evidence,
            what_breaks="unknown until it is investigated",
            how_to_restore="from quarantine, if there is another copy anywhere",
            source="rules",
        )
        proposals.append(proposal)

    # Unknown small files above 1 MiB: grouped into one Inspect card while
    # the total stays inside the budget. Over the budget they are listed
    # one by one with sizes, so nothing silently disappears.
    total_small = sum(session.facts[p].size for p in unknown_small)
    if unknown_small and total_small <= UNKNOWN_BUDGET_BYTES:
        proposal = Proposal(
            id=_proposal_id("S", unknown_small),
            item_ids=list(unknown_small),
            paths=list(unknown_small),
            category="unknown-small",
            tier=INSPECT,
            reason="a batch of smaller files nothing could identify",
            evidence=[f"{len(unknown_small)} files, {total_small} bytes total"],
            what_breaks="unknown, they were not investigated individually",
            how_to_restore="from quarantine, one by one",
            source="rules",
        )
        proposals.append(proposal)
    elif unknown_small:
        for path in sorted(unknown_small, key=lambda p: -session.facts[p].size):
            fact = session.facts[path]
            session.unexamined.append({
                "path": path,
                "size": fact.size,
                "note": "unknown small file, not examined",
            })

    if tiny:
        session.unexamined.append({
            "path": "",
            "size": sum(session.facts[p].size for p in tiny),
            "note": f"{len(tiny)} files under 1 MiB with no rule "
                    "classification were not examined",
        })

    # Run every rule proposal through the same gate the agent faces.
    gated: list[Proposal] = []
    for proposal in proposals:
        verdict = gate_proposal(proposal, session)
        session.gate_log.append({"source": proposal.source, **verdict.to_json()})
        if verdict.verdict == "ok" and verdict.proposal is not None:
            gated.append(verdict.proposal)

    session.proposals = gated
    return gated


def _rule_proposal(entry: dict, fact, path: str) -> Proposal:
    evidence = [f"{fact.size} bytes"]
    if entry.get("owner_app"):
        evidence.append(f"owned by {entry['owner_app']}")
    if fact.hardlink_count > 1:
        evidence.append(f"hardlinked {fact.hardlink_count} times, space may not return")
    reclaim = fact.size if fact.hardlink_count == 1 else 0
    return Proposal(
        id=_proposal_id(entry["category"], [path]),
        item_ids=[path],
        paths=[path],
        category=entry["category"],
        tier=entry["tier"],
        reason=f"{entry['reason']} (about {reclaim} bytes return after purge)",
        evidence=evidence,
        what_breaks=entry["what_breaks"],
        how_to_restore=entry["how_to_restore"],
        source="rules",
        group=entry["group"],
    )


def _duplicate_proposals(session: ScanSession) -> list[Proposal]:
    groups: dict[str, list[str]] = {}
    for path, fact in session.facts.items():
        if fact.is_duplicate and fact.kind == "file" and not fact.note \
                and not fact.in_use and not _in_git_dir(path):
            groups.setdefault(fact.duplicate_group, []).append(path)

    proposals: list[Proposal] = []
    for digest, paths in groups.items():
        if len(paths) < 2:
            continue
        keeper = min(paths, key=lambda p: (session.facts[p].mtime_ns, len(p)))
        non_keepers = [p for p in paths if p != keeper]
        if not non_keepers:
            continue
        total = sum(session.facts[p].size for p in non_keepers)
        keeper_fact = session.facts[keeper]
        evidence = [
            f"identical content: sha256 {digest[:16]}...",
            f"keeper: {keeper} (oldest copy)",
            f"{len(non_keepers)} extra cop{'y' if len(non_keepers) == 1 else 'ies'}, "
            f"{total} bytes return after purge",
        ]
        if keeper_fact.hardlink_count > 1:
            evidence.append("hardlinks involved, space may not return")
        proposal = Proposal(
            id=_proposal_id("dup", non_keepers),
            item_ids=list(non_keepers),
            paths=list(non_keepers),
            category="duplicate",
            tier=SAFE,
            reason=f"exact duplicate of {os.path.basename(keeper)}, keep the oldest copy",
            evidence=evidence,
            what_breaks="nothing, the keeper still has the identical content",
            how_to_restore="restore from quarantine, or copy the keeper back",
            source="rules",
            group="duplicates",
        )
        proposals.append(proposal)
    return proposals


# ---------------------------------------------------------------------------
# Agent boundary
# ---------------------------------------------------------------------------


def merge_agent_proposals(session: ScanSession, agent_proposals: list[dict]) -> dict:
    """Validate LLM output and merge it with the rule proposals.

    Every agent proposal is checked against the scan and the floors. The
    returned report lists accepted, raised and rejected proposals so the
    harness can show exactly what the gate did.
    """
    accepted: list[Proposal] = []
    report: dict = {"accepted": [], "rejected": [], "raised": []}

    # Keep existing rule proposals; agent proposals may only add coverage
    # for unknowns or raise tiers on existing ones.
    existing = {p.id: p for p in session.proposals}

    for raw in agent_proposals:
        try:
            proposal = Proposal.from_json(raw)
            proposal.source = "agent"
        except (ValueError, KeyError, TypeError) as exc:
            report["rejected"].append({"proposal": raw, "why": f"invalid proposal: {exc}"})
            continue

        verdict = gate_proposal(proposal, session)
        session.gate_log.append({"source": "agent", **verdict.to_json()})

        if verdict.verdict != "ok":
            report["rejected"].append({
                "proposal_id": proposal.id,
                "why": "; ".join(verdict.reasons) or verdict.verdict,
            })
            continue

        merged = verdict.proposal
        assert merged is not None
        # Remember any tier raise for the report.
        for change in verdict.tier_changes:
            report["raised"].append(change)

        # If this overlaps an existing rule proposal by paths, take the
        # riskier tier of the two and keep the rule's id. The agent's
        # investigation is kept, not thrown away: its reason, evidence,
        # what breaks and how to restore replace the generic rule text on
        # the card, and the card is labeled as the AI's explanation. The
        # tier stays at the higher of the two, which is never below the
        # floor because both proposals already passed the gate.
        overlap = _find_overlap(merged, existing)
        if overlap is not None:
            overlap.tier = max_tier(overlap.tier, merged.tier)
            applied = []
            if merged.reason.strip():
                overlap.reason = merged.reason
                applied.append("reason")
            if merged.evidence:
                overlap.evidence = list(merged.evidence)
                applied.append("evidence")
            if merged.what_breaks.strip():
                overlap.what_breaks = merged.what_breaks
                applied.append("what_breaks")
            if merged.how_to_restore.strip():
                overlap.how_to_restore = merged.how_to_restore
                applied.append("how_to_restore")
            overlap.agent_explained = bool(applied)
            report["accepted"].append({
                "proposal_id": overlap.id,
                "note": f"merged with rule proposal {overlap.id}, "
                        f"agent explanation kept ({', '.join(applied) or 'none'})"
                        if applied else f"merged with rule proposal {overlap.id}",
            })
            continue

        existing[merged.id] = merged
        accepted.append(merged)
        report["accepted"].append({"proposal_id": merged.id})

    session.proposals = list(existing.values())
    return report


def _find_overlap(proposal: Proposal, existing: dict[str, Proposal]) -> Proposal | None:
    proposal_set = set(proposal.paths) | set(proposal.item_ids)
    for other in existing.values():
        other_set = set(other.paths) | set(other.item_ids)
        if proposal_set & other_set:
            return other
    return None


# ---------------------------------------------------------------------------
# Decision binding: the only door into the executor
# ---------------------------------------------------------------------------


def _keeper_of(session: ScanSession, proposal: Proposal) -> tuple[str, int, int, str]:
    """The copy of a duplicate group that stays, with its fingerprint.

    Same choice rule the cards use: the oldest mtime, ties to the shortest
    path, always outside the proposal's own paths. An empty tuple result
    means no verified keeper exists and nothing of this group may move.
    """
    if proposal.category != "duplicate" or not proposal.paths:
        return "", 0, 0, ""
    first = session.fact_for(proposal.paths[0])
    if first is None or not first.is_duplicate:
        return "", 0, 0, ""
    best_path, best_key = "", None
    for fact in session.facts.values():
        if (fact.is_duplicate and fact.duplicate_group == first.duplicate_group
                and fact.kind == "file" and not fact.note and not fact.in_use
                and fact.path not in proposal.paths):
            key = (fact.mtime_ns, len(fact.path))
            if best_key is None or key < best_key:
                best_path, best_key = fact.path, key
    if not best_path:
        return "", 0, 0, ""
    keeper = session.facts[best_path]
    return best_path, keeper.size, keeper.mtime_ns, keeper.sha256


def bind_decisions(
    session: ScanSession,
    decisions: list,
) -> tuple[list, list[dict]]:
    """Turn approved decisions into executor input, or refuse.

    A decision is honoured only when:

    - the review was confirmed in the swipe app (session.confirmed_at),
    - its proposal id exists in this session,
    - its proposal digest matches the digest of the proposal as gated,
    - the proposal is still present with the same paths.

    Anything else lands in refusals and never reaches the executor. The
    returned list contains ApprovedItem objects, the only type the
    executor accepts.
    """
    from .types import APPROVE, ApprovedItem, Decision  # local import: no cycle

    approved: list[ApprovedItem] = []
    refusals: list[dict] = []

    by_id = {p.id: p for p in session.proposals}
    seen_decisions: set[str] = set()

    for decision in decisions:
        if decision.proposal_id in seen_decisions:
            refusals.append({
                "proposal_id": decision.proposal_id,
                "why": "duplicate decision for one proposal",
            })
            continue
        seen_decisions.add(decision.proposal_id)

        proposal = by_id.get(decision.proposal_id)
        if proposal is None:
            refusals.append({
                "proposal_id": decision.proposal_id,
                "why": "unknown proposal: not in this session",
            })
            continue
        if decision.proposal_digest != proposal.digest:
            refusals.append({
                "proposal_id": decision.proposal_id,
                "why": "proposal changed since the decision was made",
            })
            continue
        if decision.kind != APPROVE:
            continue  # keep and later decide nothing
        if not session.confirmed_at:
            refusals.append({
                "proposal_id": decision.proposal_id,
                "why": "the review was never confirmed in the swipe app, "
                       "so this approval cannot reach the executor",
            })
            continue

        # The gate verdict is re-checked here: the proposal must still
        # pass, and every fact must still exist unchanged.
        verdict = gate_proposal(proposal, session)
        if verdict.verdict != "ok":
            refusals.append({
                "proposal_id": decision.proposal_id,
                "why": "proposal no longer passes the gate: " + "; ".join(verdict.reasons),
            })
            continue

        # A folder proposal moves every file inside it as one item.
        first_fact = session.fact_for(proposal.paths[0]) if proposal.paths else None
        if first_fact is not None and first_fact.kind == "dir" and proposal.item_ids:
            move_paths = list(proposal.item_ids)
            folder_root = proposal.paths[0]
            prefix = folder_root.rstrip(os.sep) + os.sep
            folder_entries = [
                {
                    "rel": os.path.relpath(fp, folder_root),
                    "kind": ff.kind,
                    "target": ff.link_target if ff.kind == "symlink" else "",
                }
                for fp, ff in session.facts.items()
                if fp.startswith(prefix) and ff.kind in ("dir", "symlink")
            ]
        else:
            move_paths = list(proposal.paths)
            folder_root = ""
            folder_entries = []

        for path in move_paths:
            fact = session.fact_for(path)
            if fact is None or fact.kind != "file":
                refusals.append({
                    "proposal_id": decision.proposal_id,
                    "why": f"item is not a scanned regular file: {path}",
                })
                continue
            digest = fact.sha256
            if not digest:
                # The only kind of item allowed without a scan time digest
                # is a too large to hash file, and only at the moment it is
                # about to move. Hash it now; the executor still verifies
                # size and mtime against the scan and the digest against
                # this moment.
                if fact.note != TOO_LARGE_NOTE:
                    refusals.append({
                        "proposal_id": decision.proposal_id,
                        "why": f"item is not a hashable scanned file: {path}",
                    })
                    continue
                from .hash import compute_sha256

                try:
                    digest = compute_sha256(fact.path)
                except OSError:
                    refusals.append({
                        "proposal_id": decision.proposal_id,
                        "why": f"could not hash before the move: {path}",
                    })
                    continue
            keeper_path, keeper_size, keeper_mtime, keeper_sha = \
                _keeper_of(session, proposal)
            if proposal.category == "duplicate" and not keeper_path:
                refusals.append({
                    "proposal_id": decision.proposal_id,
                    "why": "no verified keeper for this duplicate group, "
                           "refusing: never every copy moves",
                })
                continue
            approved.append(ApprovedItem(
                proposal_id=proposal.id,
                path=fact.path,
                size=fact.size,
                mtime_ns=fact.mtime_ns,
                sha256=digest,
                category=proposal.category,
                tier=proposal.tier,
                keeper_path=keeper_path,
                keeper_size=keeper_size,
                keeper_mtime_ns=keeper_mtime,
                keeper_sha256=keeper_sha,
                folder_root=folder_root,
                folder_entries=folder_entries,
            ))

    return approved, refusals
