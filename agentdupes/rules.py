"""Known pattern classification. Rules only, no LLM.

Stage 2 of the investigation ladder: caches, build output, package stores,
installers and exact duplicates are classified by rules with evidence.
Every rule states what breaks and how to get the items back.

Matching is component based: a rule fires when the expected folder name is
an ancestor component of the scanned path, so deep nesting inside a cache
tree still classifies correctly. Policy floors always win over rules, so a
mis-classified personal file can never land below its floor.
"""

from __future__ import annotations

import os
from typing import Callable, Optional

from .types import CAUTION, INSPECT, SAFE, FileFact, ScanSession

# Browser root components and the cache folder names used inside them.
_BROWSER_ROOTS = {
    "google-chrome", "google-chrome-beta", "chromium", "mozilla",
    "firefox", "brave-browser", "microsoft-edge", "vivaldi", "opera",
    "arc", "thorium", "librewolf",
}
_BROWSER_CACHE_NAMES = {
    "cache", "cache2", "code cache", "gpucache", "dawncache",
    "shadercache", "startupcache", "cachestorage",
}

# Build output folder names that are unambiguous on their own.
_BUILD_COMPONENTS = {
    "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".next", ".nuxt", ".turbo", ".vite", ".parcel-cache",
}
# Build output names that need a project marker nearby to be trusted.
_MARKER_BUILD_NAMES = {"target", "build", "dist", "out", "bower_components"}

# Folder names proposed as ONE item (P3-16): the whole tree moves and is
# restored together, so the card shows a total size and a file count.
FOLDER_COMPONENTS = _BUILD_COMPONENTS



def build_has_project_marker(path: str, session: ScanSession,
                             names: set[str], depth: int = 2) -> bool:
    """True when path is or sits inside a named build folder with project
    evidence (a marker file) within `depth` parent directories of that folder."""
    cur = path
    while True:
        base = os.path.basename(cur).lower()
        parent = os.path.dirname(cur)
        if base in names:
            d = parent
            for _ in range(max(1, depth)):
                if d in session.dir_markers:
                    return True
                nd = os.path.dirname(d)
                if nd == d:
                    break
                d = nd
        if parent == cur:
            break
        cur = parent
    return False


class Ctx:
    def __init__(self, session: ScanSession, fact: FileFact) -> None:
        self.session = session
        self.fact = fact
        self.parts = [p.lower() for p in fact.path.split(os.sep) if p]
        self.name = self.parts[-1] if self.parts else ""
        self.ancestors = self.parts[:-1]
        self.parent = os.path.dirname(fact.path)

    def ancestor(self, component: str) -> bool:
        return component in self.ancestors

    def adjacent(self, a: str, b: str) -> bool:
        for i in range(len(self.parts) - 1):
            if self.parts[i] == a and self.parts[i + 1] == b:
                return True
        return False

    def parent_has_marker(self, depth: int = 2) -> bool:
        """True when a nearby ancestor directory holds a project marker."""
        d = self.parent
        for _ in range(max(1, depth)):
            if d in self.session.dir_markers:
                return True
            nd = os.path.dirname(d)
            if nd == d:
                break
            d = nd
        return False


def _in_downloads(c: Ctx) -> bool:
    return "downloads" in c.parts[-4:]


def _is_app_cache(c: Ctx) -> bool:
    if c.ancestor(".cache"):
        return True
    if c.adjacent("library", "caches"):
        return True
    for a in c.ancestors:
        if a.endswith(".cache") or a in ("caches", "cache"):
            # ~/projects/app/cache stays out of Safe; only standard roots.
            return a in (".cache", "caches")
    return False


def _is_browser_cache(c: Ctx) -> bool:
    under_browser = any(a in _BROWSER_ROOTS for a in c.parts)
    if not under_browser:
        return False
    if c.name in _BROWSER_CACHE_NAMES:
        return True
    if c.ancestors and c.ancestors[-1] in _BROWSER_CACHE_NAMES:
        return True
    return False


def _is_package_store(c: Ctx) -> bool:
    if c.ancestor("_cacache"):
        return True
    if c.adjacent("cargo", "registry"):
        return True
    if c.adjacent(".m2", "repository"):
        return True
    if c.adjacent(".gradle", "caches"):
        return True
    if c.adjacent(".nuget", "packages"):
        return True
    if "go" in c.parts and c.adjacent("pkg", "mod"):
        return True
    return False


RULES: list = []


def rule(category, tier, reason, what_breaks, how_to_restore,
         match: Callable[[Ctx], bool], owner_app: str = "", group: str = ""):
    RULES.append({
        "category": category, "tier": tier, "reason": reason,
        "what_breaks": what_breaks, "how_to_restore": how_to_restore,
        "match": match, "owner_app": owner_app, "group": group,
    })


rule(
    category="browser-cache", tier=SAFE,
    reason="browser cache: the browser re-downloads pages as needed",
    what_breaks="websites load a little slower the first time you visit them again",
    how_to_restore="no restore needed, the browser refetches",
    match=lambda c: _is_browser_cache(c),
    group="caches",
)
rule(
    category="app-cache", tier=SAFE,
    reason="app cache: the app rebuilds it from its real data",
    what_breaks="the owning app is slower on next launch while it rebuilds the cache",
    how_to_restore="no restore needed, the app regenerates it",
    match=lambda c: _is_app_cache(c),
    group="caches",
)
rule(
    category="package-store", tier=SAFE,
    reason="package manager store: downloads again from the registry on demand",
    what_breaks="the next install or build re-downloads packages over the network",
    how_to_restore="recreated automatically by the package manager",
    match=lambda c: _is_package_store(c),
    owner_app="package manager",
    group="caches",
)
rule(
    category="build-output", tier=SAFE,
    reason="build output: produced again by the build from sources",
    what_breaks="the next build of that project runs from scratch",
    how_to_restore="run the project build command again",
    match=lambda c: build_has_project_marker(
        c.fact.path, c.session, _BUILD_COMPONENTS | _MARKER_BUILD_NAMES, 2
    ),
    owner_app="build tool",
    group="builds",
)
rule(
    category="venv", tier=CAUTION,
    reason="virtual environment: reinstallable from the project lockfile",
    what_breaks="the project needs its environment recreated before it runs again",
    how_to_restore="recreate it, for example: python3 -m venv .venv, then install",
    match=lambda c: (c.name in (".venv", "venv") or c.ancestor(".venv"))
                    and c.parent_has_marker(2),
    owner_app="python",
    group="builds",
)
rule(
    category="installer", tier=CAUTION,
    reason="installer in Downloads: already installed apps do not need it",
    what_breaks="nothing, the installed app stays installed",
    how_to_restore="download the installer again from its website",
    match=lambda c: _in_downloads(c) and c.name.endswith(
        (".exe", ".msi", ".msix", ".deb", ".rpm", ".pkg", ".appimage")
    ),
    group="installers",
)
rule(
    category="disk-image", tier=INSPECT,
    reason="disk image: it may hold the only copy of whatever is inside",
    what_breaks="anything stored only inside the image becomes unreachable",
    how_to_restore="only from quarantine, or from where the image came from",
    match=lambda c: c.name.endswith((".iso", ".img", ".dmg", ".vhd", ".vhdx",
                                     ".vdi", ".vmdk", ".qcow2")),
    group="installers",
)

# Largest-first threshold for unknowns the agent should look at.
UNKNOWN_INVESTIGATE_BYTES = 10 * 1024 * 1024
# Unknowns below this total are reported as unexamined, not card by card.
UNKNOWN_BUDGET_BYTES = 50 * 1024 * 1024
# Files under this size are never carded individually, only counted.
CARD_MIN_BYTES = 1024 * 1024


def classify(fact: FileFact, session: ScanSession) -> Optional[dict]:
    """First matching rule for one fact, or None when unknown.

    Folders classify too: a directory named node_modules matches the
    build output rule, which is what lets a whole folder be proposed as
    one item and lets the gate waive the non-file floor for it.
    """
    if fact.kind not in ("file", "dir") or fact.note:
        return None
    if fact.kind == "file" and fact.sha256 == "":
        return None
    ctx = Ctx(session, fact)
    for entry in RULES:
        if entry["match"](ctx):
            return entry
    return None
