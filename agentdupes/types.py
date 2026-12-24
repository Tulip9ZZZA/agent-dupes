"""AgentDupes data types.

Data first: every object crossing a boundary (LLM output, decisions from the
swipe app, executor input) is one of these types and is validated there.

Illegal states are unrepresentable by construction:

- ``ApprovedItem`` can only be created from a ``Decision`` that references a
  proposal id and digest that exist and match, for a proposal that passed the
  policy gate. The executor only accepts ``ApprovedItem`` lists.
- Tiers are an ordered enum. The policy gate may raise a tier, never lower it.
- A digest is always 64 hex characters. An empty or short digest is a
  construction error, never a silent "matches anything" value.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Optional

# ---------------------------------------------------------------------------
# Tiers
# ---------------------------------------------------------------------------

SAFE = "safe"
CAUTION = "caution"
INSPECT = "inspect"

TIER_RANK = {SAFE: 0, CAUTION: 1, INSPECT: 2}
TIERS = (SAFE, CAUTION, INSPECT)


class Tier:
    """Immutable named tier with ordering helpers."""

    def __init__(self, name: str) -> None:
        if name not in TIER_RANK:
            raise ValueError(f"unknown tier: {name!r}")
        self.name = name

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"Tier({self.name})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Tier) and other.name == self.name

    def __hash__(self) -> int:
        return hash(("tier", self.name))

    @property
    def rank(self) -> int:
        return TIER_RANK[self.name]

    def raise_to(self, other: "Tier") -> "Tier":
        """Return the riskier of self and other. Never lowers."""
        return other if other.rank > self.rank else self


def max_tier(a: str, b: str) -> str:
    """Return the riskier of two tier names."""
    if a not in TIER_RANK or b not in TIER_RANK:
        raise ValueError(f"unknown tier in ({a!r}, {b!r})")
    return a if TIER_RANK[a] >= TIER_RANK[b] else b


# ---------------------------------------------------------------------------
# Decisions from the swipe app
# ---------------------------------------------------------------------------

APPROVE = "approve"
KEEP = "keep"
LATER = "later"
DECISION_KINDS = (APPROVE, KEEP, LATER)

# A proposal is pinned by a content digest so an altered proposal cannot be
# approved with a stale decision.
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def proposal_digest(proposal: dict) -> str:
    """Stable digest of everything decision relevant in a proposal."""
    payload = {
        "id": proposal.get("id"),
        "category": proposal.get("category"),
        "tier": proposal.get("tier"),
        "item_ids": sorted(proposal.get("item_ids") or []),
        "paths": sorted(proposal.get("paths") or []),
        "reason": proposal.get("reason", ""),
        "evidence": list(proposal.get("evidence") or []),
        "what_breaks": proposal.get("what_breaks", ""),
        "how_to_restore": proposal.get("how_to_restore", ""),
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _require_hex64(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise ValueError(f"{what} must be a 64 hex char sha256 digest")
    return value


# ---------------------------------------------------------------------------
# FileFact
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FileFact:
    """One fact set the scanner collected about one path.

    Built only by the scanner. The agent reads these, it never writes them.
    """

    path: str                      # absolute path as scanned (no symlink resolution for the entry itself)
    size: int                      # bytes of file content, 0 for links and specials
    allocated_size: int            # st_blocks * 512, approximate on some filesystems
    mtime_ns: int
    sha256: str                    # 64 hex chars for regular files, "" for links and specials
    kind: str                      # "file", "dir", "symlink", "other"
    link_target: str               # for symlinks, the raw stored target
    link_resolved: str             # for symlinks, the resolved absolute target ("" if broken)
    owner_app: str                 # owning app or package guess from known patterns, "" if unknown
    git_state: str                 # "", "clean", "dirty", "unpushed", "unknown"
    cloud_synced: bool
    in_use: bool                   # recently modified or a live special file
    file_type: str                 # sniffed type like "image/png", "" if unknown
    is_duplicate: bool = False     # part of an exact duplicate group
    duplicate_group: str = ""      # digest shared with the group
    hardlink_count: int = 1        # st_nlink for regular files
    protected: bool = False        # protected path (never proposed, checked in code)
    note: str = ""                 # short scanner note, e.g. "modified during scan"

    def to_json(self) -> dict:
        return dict(self.__dict__)

    @staticmethod
    def from_json(data: dict) -> "FileFact":
        known = {f for f in FileFact.__dataclass_fields__}  # type: ignore[attr-defined]
        missing = known - set(data)
        if missing:
            raise ValueError(f"FileFact missing fields: {sorted(missing)}")
        fact = FileFact(
            path=str(data["path"]),
            size=int(data["size"]),
            allocated_size=int(data["allocated_size"]),
            mtime_ns=int(data["mtime_ns"]),
            sha256=_require_hex64(data["sha256"], "filefact sha256") if data.get("sha256") else "",
            kind=str(data["kind"]),
            link_target=str(data.get("link_target", "")),
            link_resolved=str(data.get("link_resolved", "")),
            owner_app=str(data.get("owner_app", "")),
            git_state=str(data.get("git_state", "")),
            cloud_synced=bool(data.get("cloud_synced", False)),
            in_use=bool(data.get("in_use", False)),
            file_type=str(data.get("file_type", "")),
            is_duplicate=bool(data.get("is_duplicate", False)),
            duplicate_group=str(data.get("duplicate_group", "")),
            hardlink_count=int(data.get("hardlink_count", 1)),
            protected=bool(data.get("protected", False)),
            note=str(data.get("note", "")),
        )
        if fact.kind not in ("file", "dir", "symlink", "other"):
            raise ValueError(f"unknown FileFact kind: {fact.kind!r}")
        return fact


# ---------------------------------------------------------------------------
# Proposal
# ---------------------------------------------------------------------------


@dataclass
class Proposal:
    """A proposal to clean a set of items, from rules or from the agent.

    ``source`` is "rules" or "agent". Agent proposals are merged through the
    policy gate, which may raise the tier or reject the proposal, never lower.
    """

    id: str
    item_ids: list[str]            # FileFact paths this covers
    paths: list[str]               # explicit paths, must all appear in the scan
    category: str                  # e.g. "app-cache", "installer", "duplicate"
    tier: str
    reason: str                    # one sentence, plain language
    evidence: list[str]            # short fact based strings, no file contents
    what_breaks: str = ""          # "if this goes, then ..."
    how_to_restore: str = ""       # "to get it back ..."
    source: str = "rules"
    group: str = ""                # swipe group key for Safe tier cards
    agent_explained: bool = False  # an agent investigation filled the text

    def __post_init__(self) -> None:
        if self.tier not in TIER_RANK:
            raise ValueError(f"unknown tier: {self.tier!r}")
        if self.source not in ("rules", "agent"):
            raise ValueError(f"unknown proposal source: {self.source!r}")
        if not self.id:
            raise ValueError("proposal id must not be empty")
        if not self.paths and not self.item_ids:
            raise ValueError("proposal must name at least one path or item id")

    @property
    def digest(self) -> str:
        """Digest of everything the human decided on, computed live.

        If any claim on the proposal changes after the decision was
        recorded, the digest no longer matches and the decision is
        refused by bind_decisions.
        """
        return proposal_digest(self.to_json())

    def to_json(self) -> dict:
        data = {
            "id": self.id,
            "item_ids": list(self.item_ids),
            "paths": list(self.paths),
            "category": self.category,
            "tier": self.tier,
            "reason": self.reason,
            "evidence": list(self.evidence),
            "what_breaks": self.what_breaks,
            "how_to_restore": self.how_to_restore,
            "source": self.source,
            "agent_explained": self.agent_explained,
        }
        if self.group:
            data["group"] = self.group
        return data

    @staticmethod
    def from_json(data: dict) -> "Proposal":
        required = ("id", "category", "tier", "reason")
        missing = [k for k in required if not str(data.get(k, "")).strip()]
        if missing:
            raise ValueError(f"proposal missing required fields: {missing}")
        item_ids = [str(p) for p in (data.get("item_ids") or [])]
        paths = [str(p) for p in (data.get("paths") or [])]
        if not paths and not item_ids:
            raise ValueError("proposal must name at least one path")
        return Proposal(
            id=str(data["id"]),
            item_ids=item_ids,
            paths=paths,
            category=str(data["category"]),
            tier=str(data["tier"]).strip().lower(),
            reason=str(data["reason"]),
            evidence=[str(e) for e in (data.get("evidence") or [])],
            what_breaks=str(data.get("what_breaks", "")),
            how_to_restore=str(data.get("how_to_restore", "")),
            source=str(data.get("source", "agent")),
            group=str(data.get("group", "")),
            agent_explained=bool(data.get("agent_explained", False)),
        )


# ---------------------------------------------------------------------------
# Decision and approved items
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Decision:
    """One swipe. References a proposal id plus its digest at decision time."""

    proposal_id: str
    proposal_digest: str
    kind: str                      # approve / keep / later
    timestamp: str                 # ISO 8601 UTC
    decided_by: str = "user"       # "user" for the swipe app

    def to_json(self) -> dict:
        return {
            "proposal_id": self.proposal_id,
            "proposal_digest": self.proposal_digest,
            "kind": self.kind,
            "timestamp": self.timestamp,
            "decided_by": self.decided_by,
        }

    @staticmethod
    def from_json(data: dict) -> "Decision":
        kind = str(data.get("kind", ""))
        if kind not in DECISION_KINDS:
            raise ValueError(f"unknown decision kind: {kind!r}")
        return Decision(
            proposal_id=str(data["proposal_id"]),
            proposal_digest=_require_hex64(data.get("proposal_digest"), "proposal_digest"),
            kind=kind,
            timestamp=str(data.get("timestamp", "")),
            decided_by=str(data.get("decided_by", "user")),
        )


@dataclass(frozen=True)
class ApprovedItem:
    """One item cleared for quarantine.

    Constructed only by ``bind_decisions`` after every check passed. The
    executor accepts nothing else, so an executor input cannot exist without
    a matching approval. Duplicate items carry the keeper's fingerprint so
    the executor can re-verify right before each move that the copy the
    user keeps is still there and unchanged: never every copy moves.
    """

    proposal_id: str
    path: str
    size: int
    mtime_ns: int
    sha256: str
    category: str
    tier: str
    keeper_path: str = ""         # the copy that stays, "" for non duplicates
    keeper_size: int = 0
    keeper_mtime_ns: int = 0
    keeper_sha256: str = ""
    folder_root: str = ""         # set when the item is part of a folder move
    folder_entries: list[dict] = field(default_factory=list)  # scanned dirs/symlinks under folder_root

    def to_json(self) -> dict:
        return dict(self.__dict__)


# ---------------------------------------------------------------------------
# Batch manifest
# ---------------------------------------------------------------------------

BATCH_VERSION = 1


@dataclass
class BatchEntry:
    """One planned or executed move in a batch manifest."""

    proposal_id: str
    original_path: str
    quarantine_path: str
    size: int
    mtime_ns: int
    sha256: str
    status: str = "planned"        # planned / moved / failed / skipped
    error: str = ""
    keeper_path: str = ""          # the duplicate copy that must stay
    folder_root: str = ""          # set when the entry is part of a folder move
    folder_quarantine_root: str = ""  # quarantined folder dir for atomic folder move

    def to_json(self) -> dict:
        return dict(self.__dict__)

    @staticmethod
    def from_json(data: dict) -> "BatchEntry":
        return BatchEntry(
            proposal_id=str(data["proposal_id"]),
            original_path=str(data["original_path"]),
            quarantine_path=str(data["quarantine_path"]),
            size=int(data["size"]),
            mtime_ns=int(data["mtime_ns"]),
            sha256=_require_hex64(data["sha256"], "batch entry sha256"),
            status=str(data.get("status", "planned")),
            error=str(data.get("error", "")),
            keeper_path=str(data.get("keeper_path", "")),
            folder_root=str(data.get("folder_root", "")),
            folder_quarantine_root=str(data.get("folder_quarantine_root", "")),
        )


@dataclass
class Batch:
    """Manifest of every move in one quarantine batch, enough to restore it."""

    batch_id: str
    created_at: str
    quarantine_root: str
    entries: list[BatchEntry] = field(default_factory=list)
    purged: bool = False

    def to_json(self) -> dict:
        return {
            "version": BATCH_VERSION,
            "batch_id": self.batch_id,
            "created_at": self.created_at,
            "quarantine_root": self.quarantine_root,
            "purged": self.purged,
            "entries": [e.to_json() for e in self.entries],
            "summary": {
                "total": len(self.entries),
                "moved": sum(1 for e in self.entries if e.status == "moved"),
                "failed": sum(1 for e in self.entries if e.status == "failed"),
                "planned": sum(1 for e in self.entries if e.status == "planned"),
            },
        }

    @staticmethod
    def from_json(data: dict) -> "Batch":
        if int(data.get("version", 0)) != BATCH_VERSION:
            raise ValueError(f"unsupported batch manifest version: {data.get('version')}")
        entries = [BatchEntry.from_json(e) for e in data.get("entries", [])]
        return Batch(
            batch_id=str(data["batch_id"]),
            created_at=str(data["created_at"]),
            quarantine_root=str(data["quarantine_root"]),
            entries=entries,
            purged=bool(data.get("purged", False)),
        )


# ---------------------------------------------------------------------------
# Scan session
# ---------------------------------------------------------------------------


@dataclass
class ScanSession:
    """Everything the scanner learned, plus gate results and decisions."""

    created_at: str = ""
    roots: list[str] = field(default_factory=list)
    facts: dict[str, FileFact] = field(default_factory=dict)   # path -> fact
    facts_by_realpath: dict[str, FileFact] = field(default_factory=dict)
    dir_markers: dict[str, list[str]] = field(default_factory=dict)  # dir -> project marker files
    proposals: list[Proposal] = field(default_factory=list)
    gate_log: list[dict] = field(default_factory=list)          # audit of gate actions
    decisions: list[Decision] = field(default_factory=list)
    unexamined: list[str] = field(default_factory=list)         # what investigation did not reach
    confirmed_at: str = ""                                      # when the review screen was confirmed

    def index_fact(self, fact: FileFact) -> None:
        """Register a fact under its scanned path and its realpath."""
        self.facts[fact.path] = fact
        try:
            self.facts_by_realpath[os.path.realpath(fact.path)] = fact
        except OSError:
            pass

    def fact_for(self, raw_path: str) -> Optional[FileFact]:
        """Look up a fact by scanned path or realpath, never by guessing."""
        fact = self.facts.get(raw_path)
        if fact is not None:
            return fact
        try:
            return self.facts_by_realpath.get(os.path.realpath(raw_path))
        except OSError:
            return None

    def to_json(self, include_facts: bool = True) -> dict:
        data: dict[str, Any] = {
            "created_at": self.created_at,
            "roots": list(self.roots),
            "proposal_count": len(self.proposals),
            "proposals": [p.to_json() for p in self.proposals],
            "gate_log": list(self.gate_log),
            "decisions": [d.to_json() for d in self.decisions],
            "confirmed_at": self.confirmed_at,
        }
        if include_facts:
            data["facts"] = {p: f.to_json() for p, f in self.facts.items()}
            data["dir_markers"] = dict(self.dir_markers)
            data["unexamined"] = list(self.unexamined)
        return data

    def save(self, path: str) -> None:
        write_json_atomic(path, self.to_json(include_facts=True))

    @staticmethod
    def load(path: str) -> "ScanSession":
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        session = ScanSession(
            created_at=str(data.get("created_at", "")),
            roots=[str(r) for r in data.get("roots", [])],
        )
        for p, f in (data.get("facts") or {}).items():
            fact = FileFact.from_json(f)
            session.facts[fact.path] = fact
            try:
                session.facts_by_realpath[os.path.realpath(fact.path)] = fact
            except OSError:
                pass
        session.dir_markers = {
            str(k): [str(v) for v in vals]
            for k, vals in (data.get("dir_markers") or {}).items()
        }
        for u in (data.get("unexamined") or []):
            if isinstance(u, dict):
                session.unexamined.append({
                    "path": str(u.get("path", "")),
                    "size": int(u.get("size", 0)),
                    "note": str(u.get("note", "")),
                })
            else:
                # Older string entries stay readable as data.
                session.unexamined.append({"path": "", "size": 0, "note": str(u)})
        session.confirmed_at = str(data.get("confirmed_at", ""))
        for p in data.get("proposals", []):
            session.proposals.append(Proposal.from_json(p))
        for d in data.get("decisions", []):
            session.decisions.append(Decision.from_json(d))
        session.gate_log = list(data.get("gate_log", []))
        return session


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------


def write_json_atomic(path: str, data: Any) -> None:
    """Durable JSON write: temp file, flush, fsync, atomic rename.

    Used for the batch manifest and for session state so a crash at any
    moment still leaves either the old or the new file, never a torn file.
    """
    import os
    import tempfile

    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".agentdupes_", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        _fsync_dir(directory)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _fsync_dir(directory: str) -> None:
    import os

    try:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def read_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)
