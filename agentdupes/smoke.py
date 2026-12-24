"""End to end smoke self test, run entirely inside a temp directory.

Mirrors the SafeDupes smoke command: build a tiny fixture, scan, propose,
decide, quarantine, verify the manifest, restore, and confirm every byte
came back identical. Prints SMOKE PASS on success.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import time

from .config import Config
from .executor import quarantine_approved, restore_batch, verify_batch
from .propose import bind_decisions, build_proposals
from .scanner import Scanner
from .types import APPROVE, Decision, ScanSession, write_json_atomic


def _write(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    # Age the file so it is not flagged as in use (recent mtime).
    old = time.time() - 3 * 86400
    os.utime(path, (old, old))


def run_smoke(verbose: bool = True) -> bool:
    tmp = tempfile.mkdtemp(prefix="agentdupes-smoke-")
    try:
        home = os.path.join(tmp, "home")
        dup = os.path.join(home, "Downloads", "cache")
        _write(os.path.join(dup, "blob-a.bin"), b"same content across copies")
        _write(os.path.join(dup, "blob-b.bin"), b"same content across copies")
        keep = os.path.join(home, "keep.txt")
        _write(keep, b"keep me")

        scanner = Scanner()
        session = scanner.scan_roots([home])
        build_proposals(session)

        target = None
        for p in session.proposals:
            if p.category == "duplicate":
                target = p
        if target is None:
            if verbose:
                print("SMOKE FAIL: no duplicate proposal")
            return False

        session.decisions = [Decision(
            proposal_id=target.id,
            proposal_digest=target.digest,
            kind=APPROVE,
            timestamp="",
        )]
        # The executor door needs a confirmed review, as in the real flow.
        session.confirmed_at = "2026-01-01T00:00:00Z"
        approved, refusals = bind_decisions(session, session.decisions)
        if refusals or len(approved) != 1:
            if verbose:
                print(f"SMOKE FAIL: binding failed {refusals}")
            return False

        config = Config(home=os.path.join(tmp, "data"))
        report = quarantine_approved(config, approved)
        if len(report.moved) != 1:
            if verbose:
                print(f"SMOKE FAIL: quarantine did not move: {report.to_json()}")
            return False

        check = verify_batch(config, report.batch.batch_id)
        if check["problems"]:
            if verbose:
                print(f"SMOKE FAIL: verify found problems: {check['problems']}")
            return False

        restore_batch(config, report.batch.batch_id)
        if not os.path.isfile(report.moved[0]):
            if verbose:
                print("SMOKE FAIL: file did not come back")
            return False
        with open(report.moved[0], "rb") as fh:
            if fh.read() != b"same content across copies":
                if verbose:
                    print("SMOKE FAIL: bytes differ after restore")
                return False
        shutil.rmtree(os.path.join(home, "Downloads"), ignore_errors=False)

        if verbose:
            print("SMOKE PASS")
        return True
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(0 if run_smoke() else 1)
