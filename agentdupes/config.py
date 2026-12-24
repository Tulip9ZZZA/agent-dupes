"""Runtime configuration. The data directory defaults to ~/.agentdupes and
can be moved with the AGENTDUPES_HOME environment variable, which the test
suite uses to keep every run inside a temporary directory.
"""

from __future__ import annotations

import os


class Config:
    def __init__(self, home: str = "") -> None:
        base = home or os.environ.get("AGENTDUPES_HOME") or os.path.expanduser("~/.agentdupes")
        self.home = os.path.abspath(base)
        self.quarantine_root = os.path.join(self.home, "quarantine")
        self.manifest_dir = os.path.join(self.home, "manifests")
        self.session_dir = os.path.join(self.home, "sessions")

    def ensure_dirs(self) -> None:
        for d in (self.home, self.quarantine_root, self.manifest_dir, self.session_dir):
            os.makedirs(d, exist_ok=True)
