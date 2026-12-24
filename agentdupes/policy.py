"""The policy gate: the layer where code decides.

Hard rules enforced here, never trusted to the LLM:

- Protected paths are checked by path components after resolving symlinks,
  never by string prefix. Protected items are rejected outright.
- Tier floors: documents, photos, videos, databases, VM and disk images,
  git work with uncommitted or unpushed state, cloud-synced files and
  anything unexplained are always at least Inspect.
- The agent may raise an item's risk. It may never lower the floor.
- A proposal naming a path the scanner never saw is rejected.
- In use or locked items are skipped and reported.
"""

from __future__ import annotations

import os
import posixpath
import re
from typing import Optional

from .types import (
    CAUTION,
    INSPECT,
    SAFE,
    TIER_RANK,
    FileFact,
    Proposal,
    ScanSession,
    max_tier,
)

PROTECTED = "protected"   # gate verdict: never proposed at all
SKIP = "skip"             # gate verdict: in use or not movable, say so
OK = "ok"

# Components that always mean credentials or keys, wherever they appear.
_CREDENTIAL_COMPONENTS = {
    ".ssh", ".gnupg", ".gpg", ".password-store", ".aws", ".azure",
    ".kube", ".docker", ".netrc",
    "keychains", "keychain",
}

# Credential stores that live two levels deep.
_CREDENTIAL_PAIRS = {
    (".config", "gcloud"),
    (".config", "rclone"),
    (".config", "sops"),
}

# Components that mean a password vault or its data.
_VAULT_COMPONENTS = {
    "bitwarden", "1password", "keepass", "keepassxc", "enpass",
    "dashlane", "lastpass", "password vault", "vaults",
}

# File name patterns for credentials, vaults and env files. Matched on the
# final name only, lowercase, with fnmatch.
_CREDENTIAL_NAMES = (
    ".env", ".env.*", "*.env",
    "id_rsa*", "id_dsa*", "id_ed25519*", "id_ecdsa*",
    "*.kdbx", "*.opvault", "*.agilekeychain", "*.keychain", "*.keychain-db",
    "*.psafe3", "*.kbx", ".htpasswd", ".pgpass", ".git-credentials",
    "*.pem", "*.p12", "*.pfx", "*.jks", "credentials", "credentials.json",
    "secrets.json", "*.secrets",
)

# Browser profile root components. Cache folders inside them are fine.
_BROWSER_ROOTS = {
    "google-chrome", "google-chrome-beta", "chromium", "mozilla",
    "firefox", "brave-browser", "microsoft-edge", "vivaldi", "opera",
    "arc", "thorium", "librewolf",
}

# Browser profile subfolders that are pure caches and can be proposed.
_BROWSER_CACHE_SUBDIRS = {
    "cache", "cache2", "code cache", "gpucache", "dawncache",
    "shadercache", "startupcache", "caches", "service worker/cachestorage",
}

# OS and program directories, compared as components of the resolved path.
_OS_LINUX = {"usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "etc",
             "boot", "opt", "proc", "sys", "dev", "run", "snap"}
# /var (and macOS /private/var) is split: these hold system state and are
# protected; var/tmp, var/folders and var/cache are designed to be
# purgeable and stay cleanable. macOS swap lives in var/vm.
_OS_VAR_PROTECTED = {"lib", "log", "spool", "mail", "db", "vm"}
_OS_MAC_ROOT = {"system", "library", "applications", "private", "usr", "bin",
                "sbin", "etc", "volumes", "cores"}
_OS_WINDOWS = {"windows", "program files", "program files (x86)", "programdata"}

# AgentDupes never scans or proposes its own data directory.
_OWN_COMPONENTS = {".agentdupes", "agent-dupes-session"}

# Where the user's home begins, learned at runtime for each scan.
_home = os.path.expanduser("~")


def _lower_components(path: str) -> list[str]:
    """Path components, lowercased, after resolving symlinks."""
    resolved = os.path.realpath(path)
    parts = []
    norm = posixpath.normpath(resolved.replace("\\", "/"))
    for part in norm.split("/"):
        if part not in ("", ".", ".."):
            parts.append(part.lower())
    return parts


def _name_matches(name: str, patterns) -> bool:
    import fnmatch

    low = name.lower()
    return any(fnmatch.fnmatchcase(low, pat) for pat in patterns)


def protected_reason(path: str, fact: Optional[FileFact] = None) -> str:
    """Return a reason string when the path is protected, else "".

    Symlinks are resolved first: a link that lands inside a protected area
    is treated as protected. Checks are component based on the resolved
    path, never string prefixes.
    """
    check = path
    if fact is not None and fact.kind == "symlink" and fact.link_resolved:
        check = fact.link_resolved

    comps = _lower_components(check)
    name = comps[-1] if comps else ""

    # AgentDupes own data.
    if ".agentdupes" in comps:
        return "AgentDupes own data"

    # Credentials and keys by folder component.
    for c in comps:
        if c in _CREDENTIAL_COMPONENTS:
            return f"credentials folder: {c}"
    for a, b in _CREDENTIAL_PAIRS:
        if a in comps and b in comps:
            return f"credentials folder: {a}/{b}"

    # Credentials, vaults and env files by file name.
    if _name_matches(name, _CREDENTIAL_NAMES):
        return "credential or secret file"

    # Password vaults.
    for c in comps:
        if c in _VAULT_COMPONENTS:
            return f"password vault data: {c}"

    # OS and program directories. Absolute check on the resolved path.
    # Windows style paths are matched from the raw path: a POSIX host
    # cannot resolve them and realpath would treat the drive letter as a
    # relative directory name.
    if re.match(r"^[A-Za-z]:[/\\]", check):
        raw = check.replace("\\", "/").lower()
        parts = [p for p in posixpath.normpath(raw).split("/") if p]
        if parts and parts[0].endswith(":"):
            parts = parts[1:]
        if parts and parts[0] in _OS_WINDOWS:
            return f"system or program directory: {parts[0]}"
    resolved = os.path.realpath(check).replace("\\", "/")
    parts = [p.lower() for p in posixpath.normpath(resolved).split("/") if p]
    if parts and parts[0].endswith(":"):
        # Windows drive letter, for example c: -> shift one component.
        parts = parts[1:]
    if parts:
        root = parts[0]
        if root == "var":
            # /var is split: caches and tmp are designed to be purgeable,
            # system state is not. macOS resolves /var to /private/var,
            # which the next branch handles with the same split.
            if len(parts) >= 2 and parts[1] in _OS_VAR_PROTECTED:
                return f"system directory: /var/{parts[1]}"
        elif root == "private":
            # macOS resolves /tmp to /private/tmp and /var to
            # /private/var, so every temp directory on a Mac lands here.
            # The purgeable temp areas stay cleanable exactly like their
            # /var counterparts; everything else under /private, plus any
            # system state under /private/var, stays protected.
            if len(parts) >= 2 and parts[1] != "tmp":
                if parts[1] == "var":
                    if len(parts) >= 3 and parts[2] in _OS_VAR_PROTECTED:
                        return f"system directory: /private/var/{parts[2]}"
                else:
                    return f"system or program directory: /private/{parts[1]}"
        elif root in _OS_LINUX or root in _OS_MAC_ROOT:
            if root == "library" and not _under_user_home(parts):
                # /Library is protected; a user Library keeps its caches.
                if not (len(parts) >= 3 and parts[2] == "caches"):
                    return f"system or program directory: /{root}"
            elif root != "library":
                return f"system or program directory: /{root}"
        if root in _OS_WINDOWS:
            return f"system or program directory: {root}"

    # Browser profiles: protected, except their cache folders.
    for i, c in enumerate(comps):
        if c in _BROWSER_ROOTS:
            rest = comps[i + 1:]
            if not rest:
                return "browser profile data"
            if rest[0] == "caches" or any(
                r in _BROWSER_CACHE_SUBDIRS or r.startswith("cache")
                for r in rest
            ):
                break  # pure browser cache, not protected
            return "browser profile data"

    return ""


def _under_user_home(parts: list[str]) -> bool:
    """True when the resolved path lives under the user's own home."""
    home_parts = [p for p in _lower_components(_home) if p != ""]
    if parts[: len(home_parts)] == home_parts:
        return True
    # macOS resolves /home/<u> style homes differently; also accept
    # Users/<name> shapes.
    return len(parts) >= 2 and parts[0] in ("users", "home")


# Extension floors: these content types are personal, always Inspect.
_DOCUMENT_EXTS = {".doc", ".docx", ".odt", ".pages", ".numbers", ".key",
                  ".rtf", ".pdf", ".txt", ".md", ".xlsx", ".xls", ".pptx", ".csv"}
_PHOTO_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic", ".heif",
               ".tiff", ".bmp", ".raw", ".cr2", ".nef", ".arw", ".dng"}
_VIDEO_EXTS = {".mp4", ".mov", ".mkv", ".avi", ".webm", ".wmv", ".flv",
               ".m4v", ".mpg", ".mpeg", ".ts"}
_AUDIO_EXTS = {".mp3", ".m4a", ".flac", ".wav", ".ogg", ".aac", ".wma"}
_DB_EXTS = {".sqlite", ".sqlite3", ".db", ".db3", ".mdb", ".duckdb",
            ".pgdump", ".dump", ".rdb"}
_DISK_IMAGE_EXTS = {".iso", ".img", ".dmg", ".vhd", ".vhdx", ".vdi", ".vmdk",
                    ".qcow2", ".raw", ".hddw"}
_WALLET_KEY_NAMES = (
    "wallet.dat", "*.wallet", "*.key", "*.keystore", "keystore*",
    "*.ppk", "*.gpg", "*.asc", "*.kdb",
)

FLOOR_REASONS = {
    "document": "a document, only you know if it matters",
    "photo": "a photo or image, only you know if it matters",
    "video": "a video, only you know if it matters",
    "audio": "an audio file, only you know if it matters",
    "database": "a database, deleting can lose structured data",
    "disk-image": "a disk or VM image, hard or impossible to get back",
    "cloud-synced": "lives in a cloud sync folder, changes propagate to every device",
    "git-work": "inside a git repository with uncommitted or unpushed work",
    "git-unknown": "inside a git repository whose state could not be verified",
    "unexplained": "no rule explains it and no evidence proves it regenerates",
    "symlink": "a link, moving it can break whatever it points to",
    "non-file": "not a plain file",
    "wallet-key": "a wallet, key or credential file, never safe without looking",
}


def floor_tier(fact: FileFact) -> tuple[str, str]:
    """Return (tier floor, floor reason) for one scanned fact.

    This is the minimum risk the gate allows. Agents and rules may raise
    above it, never below it.
    """
    if fact.kind != "file":
        if fact.kind == "dir":
            # A folder proposed as one item floors at Inspect as non-file,
            # and gate_proposal waives that exactly when a folder rule
            # classifies the directory in code.
            return INSPECT, FLOOR_REASONS["non-file"]
        reason = FLOOR_REASONS["symlink"] if fact.kind == "symlink" else FLOOR_REASONS["non-file"]
        return INSPECT, reason
    if fact.protected:
        # Callers must reject protected items before reaching here.
        return INSPECT, "protected path"
    if fact.git_state in ("dirty", "unpushed", "unknown"):
        key = "git-work" if fact.git_state in ("dirty", "unpushed") else "git-unknown"
        return INSPECT, FLOOR_REASONS[key]
    if fact.cloud_synced:
        return INSPECT, FLOOR_REASONS["cloud-synced"]

    if _name_matches(os.path.basename(fact.path), _WALLET_KEY_NAMES):
        return INSPECT, FLOOR_REASONS["wallet-key"]

    ext = os.path.splitext(fact.path)[1].lower()
    ftype = fact.file_type
    if ext in _DOCUMENT_EXTS or ftype == "application/pdf":
        return INSPECT, FLOOR_REASONS["document"]
    if ext in _PHOTO_EXTS or ftype.startswith("image/"):
        return INSPECT, FLOOR_REASONS["photo"]
    if ext in _VIDEO_EXTS or ftype.startswith("video/"):
        return INSPECT, FLOOR_REASONS["video"]
    if ext in _AUDIO_EXTS or ftype.startswith("audio/"):
        return INSPECT, FLOOR_REASONS["audio"]
    if ext in _DB_EXTS or "sqlite" in ftype:
        return INSPECT, FLOOR_REASONS["database"]
    if ext in _DISK_IMAGE_EXTS:
        return INSPECT, FLOOR_REASONS["disk-image"]
    # Inverted floor: an unknown content type is never Safe on its own.
    # Safe requires a proof, and only gate_proposal accepts proofs that
    # come from code (a matching rule or a scanner verified duplicate).
    # Agent evidence strings are never a proof.
    return INSPECT, FLOOR_REASONS["unexplained"]


class GateVerdict:
    """Outcome of running one proposal through the gate."""

    def __init__(self) -> None:
        self.verdict: str = OK
        self.reasons: list[str] = []
        self.tier_changes: list[dict] = []
        self.proposal: Optional[Proposal] = None

    def to_json(self) -> dict:
        return {
            "verdict": self.verdict,
            "reasons": self.reasons,
            "tier_changes": self.tier_changes,
            "proposal": self.proposal.to_json() if self.proposal else None,
        }


def gate_proposal(proposal: Proposal, session: ScanSession) -> GateVerdict:
    """Validate one proposal against the scan and the hard floors.

    Rejected proposals come back with verdict PROTECTED or SKIP and a
    reason list. Accepted proposals come back with any tier raises applied
    and recorded in tier_changes.
    """
    verdict = GateVerdict()

    # Every named path must exist in the scan index, compared by the
    # scanned path or its realpath. Unknown means rejected.
    facts: list[FileFact] = []
    for raw in list(proposal.paths) + list(proposal.item_ids):
        fact = session.facts.get(raw)
        if fact is None:
            try:
                fact = session.facts_by_realpath.get(os.path.realpath(raw))  # type: ignore[attr-defined]
            except OSError:
                fact = None
        if fact is None:
            verdict.verdict = PROTECTED
            verdict.reasons.append(
                f"path not seen by the scanner: {raw}"
            )
            return verdict
        facts.append(fact)

    if not facts:
        verdict.verdict = SKIP
        verdict.reasons.append("proposal covers no scanned items")
        return verdict

    # Protected paths are rejected outright, by resolved components.
    for fact in facts:
        reason = protected_reason(fact.path, fact)
        if reason or fact.protected:
            verdict.verdict = PROTECTED
            verdict.reasons.append(f"protected path ({reason or 'scanner marked'}): {fact.path}")
            return verdict

    # In use or locked items are skipped and reported, never proposed.
    for fact in facts:
        if fact.in_use or fact.note == "modified during scan":
            verdict.verdict = SKIP
            verdict.reasons.append(f"in use or changed during scan, skipped: {fact.path}")
            return verdict

    # Agent proposals must carry evidence for every claim. Anything the
    # agent cannot explain with evidence, or cannot answer "what breaks"
    # and "how to restore" for, lands at Inspect.
    if proposal.source == "agent" and (
        not proposal.evidence
        or not proposal.what_breaks.strip()
        or not proposal.how_to_restore.strip()
    ):
        if proposal.tier != INSPECT:
            proposal.tier = INSPECT
        verdict.tier_changes.append({
            "proposal_id": proposal.id,
            "raised_to": INSPECT,
            "why": FLOOR_REASONS["unexplained"],
        })

    # Never lower the floor: take the riskiest floor across all items.
    floor = SAFE
    floor_why = ""
    for fact in facts:
        t, why = floor_tier(fact)
        if t == INSPECT and why in (FLOOR_REASONS["unexplained"],
                                    FLOOR_REASONS["non-file"]) \
                and _code_proves_regenerable(proposal, fact, session):
            # A proof from code, never from the agent: this exact file is
            # covered by a matching classification rule, is a scanner
            # verified duplicate, or is a folder a folder rule classifies,
            # so the unexplained or non-file floor does not apply.
            t = SAFE
            why = ""
        if t == INSPECT:
            floor = INSPECT
            floor_why = why
            break
        if t == CAUTION:
            floor = CAUTION
            floor_why = floor_why or why
    if TIER_RANK[proposal.tier] < TIER_RANK[floor]:
        verdict.tier_changes.append({
            "proposal_id": proposal.id,
            "raised_to": floor,
            "why": floor_why or "policy floor",
        })
        proposal.tier = floor
    elif proposal.source == "agent":
        # An agent may raise risk on its own; that is kept as-is.
        pass

    verdict.proposal = proposal
    return verdict


def _code_proves_regenerable(proposal: Proposal, fact: FileFact,
                             session: ScanSession) -> bool:
    """True only when code, not the agent, proves this file regenerates.

    Exactly two proofs exist:

    - a classification rule matched this path in code and the proposal
      claims that rule's category, or
    - the scanner verified the file is an exact duplicate of another copy
      (is_duplicate was set from content digests, never from names).

    Agent evidence strings are never a proof. Re-running the classifier
    here means an agent cannot borrow a rule's proof while claiming a
    different category than the rule assigns.
    """
    from .rules import classify

    if proposal.category == "duplicate":
        return (fact.is_duplicate
                and fact.duplicate_group != ""
                and fact.duplicate_group == fact.sha256)
    entry = classify(fact, session)
    return entry is not None and entry["category"] == proposal.category


def honest_reclaim_bytes(paths: list[str], session: ScanSession) -> int:
    """Space that truly comes back, counting hardlinks conservatively.

    A file with more than one link frees space only when its last link
    goes, which cannot be proven during a scan, so such files count as 0.
    Quarantine also does not free space on the same drive until purge.
    """
    total = 0
    for p in paths:
        fact = session.facts.get(p)
        if fact is None or fact.kind != "file":
            continue
        if fact.hardlink_count > 1:
            continue
        total += fact.size
    return total
