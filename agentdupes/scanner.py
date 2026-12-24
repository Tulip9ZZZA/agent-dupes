"""The scanner: walks disk, hashes, measures, collects facts.

It never judges. Classification happens in rules.py and policy.py. The
scanner follows no symlinks, scans only the roots it was given, and marks
files that changed while it was walking so the executor can refuse them.
"""

from __future__ import annotations

import os
import subprocess
import time
from datetime import datetime, timezone

from .hash import compute_sha256, sniff_type
from .policy import protected_reason
from .types import FileFact, ScanSession

# Project marker files. Their presence makes build output rules safe to fire.
MARKER_NAMES = {
    "cargo.toml", "package.json", "pyproject.toml", "setup.py",
    "go.mod", "gemfile", "composer.json", "pom.xml", "build.gradle",
}

# Cloud sync folder components. Detection is best effort, by name.
CLOUD_COMPONENTS = {
    "dropbox", "google drive", "onedrive", "icloud drive", "icloud",
    "mobile documents", "pcloud", "box sync", "resilio sync",
}

# A file touched this many seconds before the scan is treated as in use.
IN_USE_WINDOW_SECONDS = 60

# Files above this size are not hashed during the walk. They are all
# listed, hashed lazily when they matter: as equal size duplicate
# candidates, or right before such an item is allowed to move.
DEFAULT_MAX_HASH_BYTES = 512 * 1024 * 1024

TOO_LARGE_NOTE = "too large to hash, listed for review"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def find_repo_root(path: str) -> str:
    """Nearest ancestor directory containing a .git entry."""
    current = os.path.abspath(path)
    while True:
        if os.path.isdir(os.path.join(current, ".git")):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return ""
        current = parent


def git_repo_state(repo: str) -> str:
    """Classify a git repository as clean, dirty, unpushed or unknown.

    Never raises. Anything that cannot be verified reports unknown, which
    the policy floor treats as Inspect.
    """
    try:
        dirty = subprocess.run(
            ["git", "-C", repo, "status", "--porcelain"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        if dirty.returncode != 0:
            if "not a git repository" in (dirty.stderr or "").lower():
                return ""
            return "unknown"
        if dirty.stdout.strip():
            return "dirty"
        unpushed = subprocess.run(
            ["git", "-C", repo, "rev-list", "--count", "@{u}..HEAD"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        if unpushed.returncode != 0:
            # No upstream: nothing has been pushed, treat as unpushed.
            return "unpushed"
        if unpushed.stdout.strip() and int(unpushed.stdout.strip()) > 0:
            return "unpushed"
        return "clean"
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return "unknown"


class Scanner:
    """Collect FileFacts for one or more roots. Read only."""

    def __init__(self, max_hash_bytes: int = DEFAULT_MAX_HASH_BYTES) -> None:
        self.max_hash_bytes = max_hash_bytes
        self._repo_cache: dict[str, str] = {}
        self._scan_started = time.time()

    def scan_roots(self, roots: list[str]) -> ScanSession:
        session = ScanSession(created_at=_utc_now_iso(), roots=[os.path.abspath(r) for r in roots])
        for root in session.roots:
            if not os.path.exists(root):
                raise FileNotFoundError(f"scan root does not exist: {root}")
            self._walk(session, root)
        self._lazy_hash_candidates(session)
        self._mark_duplicates(session)
        return session

    # ------------------------------------------------------------------
    # Walking
    # ------------------------------------------------------------------

    def _walk(self, session: ScanSession, root: str) -> None:
        stack = [os.path.abspath(root)]
        while stack:
            current = stack.pop()
            try:
                entries = list(os.scandir(current))
            except OSError:
                continue

            markers = []
            for entry in entries:
                name_lower = entry.name.lower()
                if name_lower in MARKER_NAMES:
                    markers.append(name_lower)
            if markers:
                session.dir_markers[current] = markers

            for entry in entries:
                path = os.path.join(current, entry.name)
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue

                if entry.is_symlink():
                    self._record_symlink(session, path, st)
                    continue

                if entry.is_dir(follow_symlinks=False):
                    self._record_dir(session, path, st)
                    stack.append(path)
                    continue

                if not entry.is_file(follow_symlinks=False):
                    self._record_special(session, path, st)
                    continue

                self._record_file(session, path, st)

    def _record_dir(self, session: ScanSession, path: str, st) -> None:
        if protected_reason(path):
            # Do not descend into protected trees, and do not index them
            # beyond the fact that they exist. Add nothing to propose.
            session.index_fact(FileFact(
                path=path, size=0, allocated_size=0, mtime_ns=st.st_mtime_ns,
                sha256="", kind="dir", link_target="", link_resolved="",
                owner_app="", git_state="", cloud_synced=False,
                in_use=False, file_type="", protected=True,
                note="protected, contents not indexed",
            ))
            return
        session.index_fact(FileFact(
            path=path, size=0, allocated_size=0, mtime_ns=st.st_mtime_ns,
            sha256="", kind="dir", link_target="", link_resolved="",
            owner_app="", git_state=self._git_state(path),
            cloud_synced=self._cloud(path), in_use=self._in_use(st),
            file_type="", protected=False,
        ))

    def _record_symlink(self, session: ScanSession, path: str, st) -> None:
        target = os.readlink(path)
        try:
            resolved = os.path.realpath(path)
            exists = os.path.exists(resolved)
        except OSError:
            resolved, exists = "", False
        session.index_fact(FileFact(
            path=path, size=0, allocated_size=0, mtime_ns=st.st_mtime_ns,
            sha256="", kind="symlink", link_target=target,
            link_resolved=resolved if exists else "",
            owner_app="", git_state=self._git_state(path),
            cloud_synced=self._cloud(path), in_use=False, file_type="",
            protected=protected_reason(path) != "",
            note="link not followed" if exists else "broken link",
        ))

    def _record_special(self, session: ScanSession, path: str, st) -> None:
        session.index_fact(FileFact(
            path=path, size=0, allocated_size=0, mtime_ns=st.st_mtime_ns,
            sha256="", kind="other", link_target="", link_resolved="",
            owner_app="", git_state=self._git_state(path),
            cloud_synced=self._cloud(path), in_use=True, file_type="",
            protected=protected_reason(path) != "",
            note="socket or fifo, skipped",
        ))

    def _record_file(self, session: ScanSession, path: str, st) -> None:
        note = ""
        too_large = st.st_size > self.max_hash_bytes
        digest = ""
        ftype = ""
        if too_large:
            note = TOO_LARGE_NOTE
        else:
            try:
                digest = compute_sha256(path)
                ftype = sniff_type(path)
            except OSError:
                note = "unreadable during scan"
        if not note and st.st_mtime_ns >= int(self._scan_started * 1e9):
            note = "modified during scan"

        allocated = st.st_blocks * 512 if getattr(st, "st_blocks", 0) else st.st_size
        session.index_fact(FileFact(
            path=path, size=st.st_size, allocated_size=allocated,
            mtime_ns=st.st_mtime_ns, sha256=digest, kind="file",
            link_target="", link_resolved="",
            owner_app="", git_state=self._git_state(path),
            cloud_synced=self._cloud(path), in_use=self._in_use(st),
            file_type=ftype, hardlink_count=max(1, st.st_nlink),
            protected=protected_reason(path) != "", note=note,
        ))

    # ------------------------------------------------------------------
    # Context helpers
    # ------------------------------------------------------------------

    def _git_internals(self, path: str) -> bool:
        """True for anything inside a .git directory."""
        return ".git" in path.replace("\\", "/").split("/")

    def _git_state(self, path: str) -> str:
        repo = find_repo_root(path)
        if not repo:
            return ""
        if repo not in self._repo_cache:
            self._repo_cache[repo] = git_repo_state(repo)
        return self._repo_cache[repo]

    def _cloud(self, path: str) -> bool:
        parts = [p.lower() for p in os.path.abspath(path).split(os.sep) if p]
        return any(p in CLOUD_COMPONENTS for p in parts)

    def _in_use(self, st) -> bool:
        age = time.time() - st.st_mtime
        return age < IN_USE_WINDOW_SECONDS

    # ------------------------------------------------------------------
    # Lazy hashing and exact duplicate detection
    # ------------------------------------------------------------------

    def _lazy_hash_candidates(self, session: ScanSession) -> None:
        """Hash large files only where the digest can change the outcome.

        Every file above the hash limit stays unhashed during the walk.
        The only reason to hash one now is duplicate detection between
        equal size candidates: files with the same byte size are grouped,
        and only groups with two or more members are hashed. Unique large
        files stay unhashed and are listed instead; their digest is
        computed when and if such an item is about to move.
        """
        by_size: dict[int, list[str]] = {}
        for path, fact in session.facts.items():
            if fact.kind != "file" or fact.sha256 or fact.note != TOO_LARGE_NOTE:
                continue
            if fact.in_use or self._git_internals(path):
                continue
            by_size.setdefault(fact.size, []).append(path)

        for size, paths in by_size.items():
            if len(paths) < 2:
                continue
            for path in paths:
                try:
                    digest = compute_sha256(path)
                    ftype = sniff_type(path)
                except OSError:
                    continue  # stays listed, never silently proposed
                fact = session.facts[path]
                session.facts[path] = FileFact(
                    **{**fact.__dict__, "sha256": digest,
                       "file_type": ftype or fact.file_type, "note": ""},
                )

    def _mark_duplicates(self, session: ScanSession) -> None:
        """Group regular files by digest. The digest is already computed.

        One inode with several hardlinks is one copy, not several, so the
        grouping is by device and inode first, content second. Git internals
        and in-use files never join duplicate groups.
        """
        by_digest: dict[str, list[str]] = {}
        for path, fact in session.facts.items():
            if fact.kind != "file" or fact.sha256 == "" or fact.note or fact.in_use:
                continue
            if self._git_internals(path):
                continue
            by_digest.setdefault(fact.sha256, []).append(path)

        for digest, paths in by_digest.items():
            if len(paths) < 2:
                continue
            # Group by inode: hardlinks of one inode are not copies.
            by_inode: dict[tuple, str] = {}
            for path in paths:
                try:
                    st = os.stat(path)
                    by_inode.setdefault((st.st_dev, st.st_ino), path)
                except OSError:
                    continue
            distinct = list(by_inode.values())
            if len(distinct) < 2:
                continue
            for path in distinct:
                fact = session.facts[path]
                session.facts[path] = FileFact(
                    **{**fact.__dict__, "is_duplicate": True,
                       "duplicate_group": digest},
                )
