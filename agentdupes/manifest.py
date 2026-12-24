"""Durable batch manifests.

A batch manifest is written before the first move (all entries planned) and
rewritten after every single move (statuses updated). Writes go through
temp file, flush, fsync, atomic rename, so a crash at any instant leaves a
manifest that is complete enough to restore everything that moved.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from .types import Batch, BatchEntry, write_json_atomic


def new_batch_id() -> str:
    import secrets

    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(4)


def manifest_path_for(config, batch_id: str) -> str:
    return os.path.join(config.manifest_dir, f"batch_{batch_id}.json")


def save_batch(config, batch: Batch) -> str:
    """Durably write the manifest. Returns its path."""
    config.ensure_dirs()
    path = manifest_path_for(config, batch.batch_id)
    write_json_atomic(path, batch.to_json())
    return path


def load_batch(config, batch_id: str) -> Batch:
    from .types import read_json

    path = manifest_path_for(config, batch_id)
    return Batch.from_json(read_json(path))


def list_batches(config) -> list[str]:
    if not os.path.isdir(config.manifest_dir):
        return []
    names = sorted(os.listdir(config.manifest_dir))
    return [n[len("batch_"):-len(".json")] for n in names
            if n.startswith("batch_") and n.endswith(".json")]


def fresh_batch(config, approved) -> Batch:
    """Create a planned batch from approved items, durably on disk."""
    folder_dsts: dict[str, str] = {}
    entries: list[BatchEntry] = []
    for item in approved:
        froot = getattr(item, "folder_root", "")
        if froot:
            if froot not in folder_dsts:
                folder_dsts[froot] = quarantine_destination(config, froot)
            fqroot = folder_dsts[froot]
            qpath = os.path.join(fqroot, os.path.relpath(item.path, froot))
        else:
            fqroot = ""
            qpath = quarantine_destination(config, item.path)
        entries.append(BatchEntry(
            proposal_id=item.proposal_id,
            original_path=item.path,
            quarantine_path=qpath,
            size=item.size,
            mtime_ns=item.mtime_ns,
            sha256=item.sha256,
            status="planned",
            keeper_path=getattr(item, "keeper_path", ""),
            folder_root=froot,
            folder_quarantine_root=fqroot,
        ))
    batch = Batch(
        batch_id=new_batch_id(),
        created_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        quarantine_root=config.quarantine_root,
        entries=entries,
    )
    save_batch(config, batch)
    return batch


def quarantine_destination(config, original_path: str) -> str:
    """Unique destination: <root>/YYYY-MM-DD/<token8>_<name>, never existing."""
    import secrets

    today = datetime.now().strftime("%Y-%m-%d")
    date_dir = os.path.join(config.quarantine_root, today)
    os.makedirs(date_dir, exist_ok=True)
    name = os.path.basename(original_path.rstrip("/")) or "unnamed"
    while True:
        candidate = os.path.join(date_dir, f"{secrets.token_hex(4)}_{name}")
        if not os.path.exists(candidate) and not os.path.islink(candidate):
            return candidate
