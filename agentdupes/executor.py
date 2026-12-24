"""The executor: re-verifies everything, then moves approved items only.

Ported ideas from SafeDupes safedupes-core (MIT), with the license notice
kept in this repository's LICENSE:

- Quarantine only. Nothing is ever overwritten or deleted here.
- Right before each move the executor re-verifies size, mtime and the full
  sha256 digest against the scan record. Any mismatch refuses the move.
  An empty digest never matches anything.
- Same filesystem moves are hardlink + unlink: the link fails with EEXIST
  if the destination appeared, so quarantine cannot clobber anything.
- Cross device moves go through a fsynced temp copy whose digest is
  checked before the link is published.
- Restore never overwrites: an existing destination is a conflict and both
  files are kept.
- Symlinks are never moved or followed. Protected paths are re-checked by
  resolved components at execution time, not trusted from the proposal.
- Purge exists, is interactive only, and refuses to run for an agent.
"""

from __future__ import annotations

import errno
import os

from .hash import compute_sha256, verify_unchanged
from .manifest import fresh_batch, load_batch, save_batch
from .policy import protected_reason
from .types import ApprovedItem, Batch, BatchEntry


class ExecutorReport:
    def __init__(self) -> None:
        self.batch: Batch | None = None
        self.moved: list[str] = []
        self.failed: list[dict] = []
        self.conflicts: list[str] = []
        self.restored: list[str] = []
        self.reconciled: list[dict] = []

    def to_json(self) -> dict:
        return {
            "batch_id": self.batch.batch_id if self.batch else None,
            "moved": list(self.moved),
            "failed": list(self.failed),
            "conflicts": list(self.conflicts),
            "restored": list(self.restored),
            "reconciled": list(self.reconciled),
        }


# ---------------------------------------------------------------------------
# Quarantine
# ---------------------------------------------------------------------------


def _keeper_intact(item: ApprovedItem) -> tuple[bool, str]:
    """Re-verify the keeper of a duplicate group right before the move.

    The scan time decision assumed another copy stays behind. If that copy
    was deleted, changed or is itself approved to move in this batch,
    moving this one would destroy the last copy, so the move is refused.
    """
    if not item.keeper_path:
        return False, "no keeper recorded, refusing to move a possibly last copy"
    if any(a.path == item.keeper_path for a in _current_batch_items):
        return False, ("keeper is approved to move in this same batch, "
                       "refusing: never every copy of a group moves")
    try:
        st = os.lstat(item.keeper_path)
    except OSError:
        return False, "keeper is missing, refusing to move: this may be the last copy"
    if os.path.islink(item.keeper_path) or not os.path.isfile(item.keeper_path):
        return False, "keeper is not a plain file, refusing to move"
    if st.st_size != item.keeper_size or st.st_mtime_ns != item.keeper_mtime_ns:
        return False, "keeper changed size or mtime after the scan, refusing to move"
    try:
        if compute_sha256(item.keeper_path) != item.keeper_sha256:
            return False, "keeper content changed after the scan, refusing to move"
    except OSError:
        return False, "keeper unreadable, refusing to move"
    return True, ""


# The approved items of the batch currently running, for the keeper check.
# Set fresh by quarantine_approved, never read outside one run.
_current_batch_items: list[ApprovedItem] = []



def _verify_folder_tree(root: str, items: list[ApprovedItem]) -> tuple[bool, str]:
    """Verify a folder's full contents against the scan before atomic rename.

    Walks with follow_symlinks=False (never follows symlinks). Blocks on any
    protected path, new entry, removed entry, changed file, changed symlink
    target, or special file.
    """
    if os.path.islink(root) or not os.path.isdir(root):
        return False, "folder is missing or no longer a real directory"
    reason = protected_reason(root)
    if reason:
        return False, f"protected at execution time ({reason})"

    expected_files = {item.path: item for item in items}
    expected_entries: list[dict] = []
    for item in items:
        if getattr(item, "folder_entries", None):
            expected_entries = list(item.folder_entries)
            break
    check_non_files = bool(expected_entries)
    expected_dirs = {e["rel"] for e in expected_entries if e.get("kind") == "dir"}
    expected_links = {
        e["rel"]: e.get("target", "")
        for e in expected_entries if e.get("kind") == "symlink"
    }

    seen_files: set[str] = set()
    seen_dirs: set[str] = set()
    seen_links: set[str] = set()

    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError as exc:
            return False, f"could not read folder during verification: {exc}"
        for entry in entries:
            path = entry.path
            rel = os.path.relpath(path, root)
            p_reason = protected_reason(path)
            if p_reason:
                return False, f"protected entry inside folder ({p_reason}): {rel}"
            if entry.is_symlink():
                try:
                    target = os.readlink(path)
                except OSError as exc:
                    return False, f"unreadable symlink inside folder: {exc}"
                if check_non_files:
                    if rel not in expected_links:
                        return False, f"new symlink appeared after scan: {rel}"
                    if expected_links[rel] != target:
                        return False, f"symlink target changed after scan: {rel}"
                seen_links.add(rel)
                continue
            if entry.is_dir(follow_symlinks=False):
                if check_non_files and rel not in expected_dirs:
                    return False, f"new subfolder appeared after scan: {rel}"
                seen_dirs.add(rel)
                stack.append(path)
                continue
            if entry.is_file(follow_symlinks=False):
                item = expected_files.get(path)
                if item is None:
                    return False, f"new file appeared inside folder after scan: {rel}"
                if not verify_unchanged(path, item.size, item.mtime_ns, item.sha256):
                    return False, ("another file in this folder changed after "
                                   "the scan, moving none of it")
                seen_files.add(path)
                continue
            return False, f"special file inside folder, refusing move: {rel}"

    if seen_files != set(expected_files):
        return False, "a file was removed from this folder after the scan, moving none of it"
    if check_non_files and seen_dirs != expected_dirs:
        return False, "a subfolder was removed from this folder after the scan, moving none of it"
    if check_non_files and seen_links != set(expected_links):
        return False, "a symlink was removed from this folder after the scan, moving none of it"
    return True, ""


def _remove_tree_no_follow(top: str) -> None:
    """Remove a quarantined directory tree without ever following symlinks."""
    if os.path.islink(top):
        os.unlink(top)
        return
    if not os.path.isdir(top):
        return
    with os.scandir(top) as it:
        for entry in it:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                os.unlink(entry.path)
            else:
                _remove_tree_no_follow(entry.path)
    os.rmdir(top)


def _prune_empty_dirs(top: str) -> None:
    """Remove a directory tree bottom up, but only what is actually empty."""
    if not os.path.isdir(top) or os.path.islink(top):
        return
    try:
        for entry in os.listdir(top):
            child = os.path.join(top, entry)
            if os.path.isdir(child) and not os.path.islink(child):
                _prune_empty_dirs(child)
    except OSError:
        return
    try:
        os.rmdir(top)  # succeeds only when the directory is empty
    except OSError:
        pass


def quarantine_approved(config, approved: list[ApprovedItem],
                        report: ExecutorReport | None = None) -> ExecutorReport:
    """Quarantine a list of ApprovedItem, the only accepted input type.

    The manifest is written before the batch starts and updated after each
    move. A crash mid-batch leaves every moved file restorable. Duplicate
    items re-verify their keeper right before each move, so the last copy
    of anything never moves. Folder moves are all or nothing: one file
    inside a folder that changed after the scan blocks the whole folder.
    """
    report = report or ExecutorReport()
    if not approved:
        return report

    batch = fresh_batch(config, approved)
    report.batch = batch
    _current_batch_items.clear()
    _current_batch_items.extend(approved)
    items_by_path = {item.path: item for item in approved}

    # Group folder entries so each folder moves with one atomic rename after
    # full tree verification (preserving symlinks, empty dirs and permissions).
    folder_items: dict[str, list[ApprovedItem]] = {}
    folder_entries_map: dict[str, list[BatchEntry]] = {}
    for item in approved:
        if item.folder_root:
            folder_items.setdefault(item.folder_root, []).append(item)
    for entry in batch.entries:
        if entry.folder_root:
            folder_entries_map.setdefault(entry.folder_root, []).append(entry)

    handled_folders: set[str] = set()
    try:
        for entry in batch.entries:
            if entry.folder_root:
                froot = entry.folder_root
                if froot in handled_folders:
                    continue
                handled_folders.add(froot)
                f_entries = folder_entries_map[froot]
                f_items = folder_items.get(froot, [])
                ok, why = _verify_folder_tree(froot, f_items)
                dst_root = f_entries[0].folder_quarantine_root
                if ok and (os.path.exists(dst_root) or os.path.islink(dst_root)):
                    ok, why = False, "quarantine destination already exists"
                if ok:
                    try:
                        os.makedirs(os.path.dirname(dst_root), exist_ok=True)
                        os.rename(froot, dst_root)
                        _fsync_dir(os.path.dirname(dst_root))
                        _fsync_dir(os.path.dirname(froot))
                    except OSError as exc:
                        if exc.errno == errno.EXDEV:
                            ok = False
                            why = ("folder is on a different filesystem from "
                                   "quarantine, refusing cross-filesystem move")
                        else:
                            ok = False
                            why = f"atomic folder move failed: {exc}"
                if ok:
                    for fe in f_entries:
                        fe.status = "moved"
                        fe.error = ""
                    try:
                        save_batch(config, batch)
                    except OSError as exc:
                        rollback_note = "folder rolled back"
                        try:
                            os.rename(dst_root, froot)
                            _fsync_dir(os.path.dirname(froot))
                            _fsync_dir(os.path.dirname(dst_root))
                        except OSError as rb_exc:
                            rollback_note = f"rollback also failed: {rb_exc}"
                        why = f"manifest write failed ({exc}), {rollback_note}"
                        for fe in f_entries:
                            fe.status = "failed"
                            fe.error = why
                            report.failed.append({"path": fe.original_path, "why": why})
                    else:
                        for fe in f_entries:
                            report.moved.append(fe.original_path)
                else:
                    for fe in f_entries:
                        fe.status = "failed"
                        fe.error = why
                        report.failed.append({"path": fe.original_path, "why": why})
                    save_batch(config, batch)
                continue

            item = items_by_path.get(entry.original_path)
            if item is not None and item.keeper_path:
                ok, why = _keeper_intact(item)
                if not ok:
                    entry.status = "failed"
                    entry.error = why
                    report.failed.append({"path": entry.original_path,
                                          "why": why})
                    save_batch(config, batch)
                    continue
            status, error = _move_one(config, entry)
            entry.status = status
            entry.error = error
            if status == "moved":
                report.moved.append(entry.original_path)
            else:
                report.failed.append({"path": entry.original_path, "why": error})
            # Durable update after every single move, so a kill mid-batch
            # still leaves a manifest that describes reality exactly.
            save_batch(config, batch)
    finally:
        _current_batch_items.clear()

    return report


def _move_one(config, entry: BatchEntry) -> tuple[str, str]:
    """Move one entry into quarantine. Returns (status, error)."""
    src = entry.original_path

    # Defense in depth: the gate already rejected protected paths, but the
    # executor re-checks by resolved components right before moving.
    reason = protected_reason(src)
    if reason:
        return "skipped", f"protected at execution time ({reason})"

    if os.path.islink(src) or not os.path.isfile(src):
        return "skipped", "not a plain regular file"

    # Gate 1: the file must still match the scan fingerprint, digest included.
    if not verify_unchanged(src, entry.size, entry.mtime_ns, entry.sha256):
        return "failed", "file changed after scan (size, mtime or digest mismatch), refusing to move"

    # Gate 2: the destination must still be free. It was chosen fresh, but
    # time passed and the disk is shared with the whole world.
    dst = entry.quarantine_path
    if os.path.exists(dst) or os.path.islink(dst):
        return "failed", "quarantine destination already exists"

    try:
        parent = os.path.dirname(dst)
        os.makedirs(parent, exist_ok=True)
        _publish_without_overwrite(src, dst, entry.sha256, entry.size)
        os.unlink(src)
        _fsync_dir(parent)
        return "moved", ""
    except FileExistsError:
        return "failed", "destination appeared during move, nothing overwritten"
    except OSError as exc:
        # The unlink after a published link is the only step that removes
        # the source; everything else leaves the source untouched.
        if os.path.exists(src) and os.path.exists(dst):
            # Source still present and a copy landed: clean the copy up,
            # keep the source, report failure. Never lose data.
            try:
                os.unlink(dst)
            except OSError:
                pass
        return "failed", f"move failed: {exc}"


def _publish_without_overwrite(src: str, dst: str, sha256: str, size: int) -> None:
    """Publish dst from src without any possibility of overwriting.

    Same filesystem: os.link fails with EEXIST if dst exists, and the
    caller sees the FileExistsError. Cross filesystem only: fsynced temp
    copy, digest check, then link the temp file into place (which still
    fails if dst appeared meanwhile), then remove the temp file.
    """
    try:
        os.link(src, dst)
        return
    except OSError as exc:
        if exc.errno != 18:  # EXDEV is the only reason to take the copy path
            raise
    # Cross device path: verified copy through a temp file.
    tmp = dst + ".agentdupes_tmp"
    try:
        _copy_synced(src, tmp)
        copied = compute_sha256(tmp)
        if copied != sha256 or os.path.getsize(tmp) != size:
            raise OSError("verified copy failed digest check, aborting the move")
        os.link(tmp, dst)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _copy_synced(src: str, dst: str) -> None:
    import shutil

    shutil.copyfile(src, dst)
    fd = os.open(dst, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Restore
# ---------------------------------------------------------------------------

# Disk states a planned entry can really be in after a crash between the
# published move and the durable manifest update.
ST_MOVED_NOT_RECORDED = "moved-not-recorded"
ST_BOTH_PRESENT = "both-copies-present"
ST_NOT_MOVED = "not-moved"
ST_MISMATCH = "mismatch"
ST_LOST = "lost"


def _plain_file(path: str) -> bool:
    return os.path.exists(path) and not os.path.islink(path) \
        and os.path.isfile(path)


def _digest_matches(path: str, entry: BatchEntry) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not _plain_file(path) or st.st_size != entry.size:
        return False
    try:
        return compute_sha256(path) == entry.sha256
    except OSError:
        return False


def _planned_disk_state(entry: BatchEntry) -> str:
    """Read only: which of the real crash states is this planned entry in?

    A planned entry lies about the disk whenever the process died after
    the move but before the manifest update, so restore and verify both
    reconcile against what is actually there.
    """
    src_present = _plain_file(entry.original_path)
    dst_present = _plain_file(entry.quarantine_path)
    if dst_present and not src_present:
        return ST_MISMATCH if not _digest_matches(entry.quarantine_path, entry) \
            else ST_MOVED_NOT_RECORDED
    if dst_present and src_present:
        return ST_MISMATCH if not _digest_matches(entry.quarantine_path, entry) \
            else ST_BOTH_PRESENT
    if src_present:
        return ST_NOT_MOVED
    return ST_LOST


_INTERRUPTED_WHY = {
    ST_MOVED_NOT_RECORDED: "the move happened but the manifest update was "
                           "interrupted, run restore to bring the file back",
    ST_BOTH_PRESENT: "the quarantine copy was published but the source is "
                     "still there, restore cleans this up without loss",
    ST_NOT_MOVED: "the move never started, the file is still at its "
                  "original path",
    ST_MISMATCH: "a copy exists but does not match the manifest, nothing "
                 "is touched until a human looks at it",
    ST_LOST: "neither the original nor the quarantine copy is on disk, "
             "possible data loss, reported loudly",
}


def _reconcile_planned(batch: Batch, report: ExecutorReport) -> None:
    """Bring planned entries face to face with the disk before restoring.

    Four outcomes:

    - moved but not recorded: digest verified, the entry becomes moved so
      the restore loop below brings it back in this same run.
    - both copies present: the quarantine copy is digest verified and
      removed, the original stays, the entry ends restored. Nothing is
      ever deleted unless its content matches the manifest.
    - never moved: left planned, the file is already where it belongs.
    - mismatch or lost: nothing is modified, the report names the paths
      so a human decides.
    """
    for entry in batch.entries:
        if entry.status != "planned":
            continue
        state = _planned_disk_state(entry)
        note = {"path": entry.original_path, "state": state,
                "action": "left as is"}
        if state == ST_MOVED_NOT_RECORDED:
            entry.status = "moved"
            note["action"] = "marked moved, restoring now"
        elif state == ST_BOTH_PRESENT:
            try:
                os.unlink(entry.quarantine_path)
            except OSError as exc:
                note["action"] = f"quarantine copy could not be removed: {exc}"
                report.reconciled.append(note)
                continue
            entry.status = "restored"
            report.restored.append(entry.original_path)
            note["action"] = "verified copy removed, original kept"
        elif state == ST_MISMATCH:
            report.conflicts.append(entry.original_path)
            note["action"] = "digest mismatch, both copies kept for review"
        elif state == ST_LOST:
            report.failed.append({
                "path": entry.original_path,
                "why": "original and quarantine copy are both missing",
            })
            note["action"] = "reported as possible data loss"
        report.reconciled.append(note)


def restore_batch(config, batch_id: str, report: ExecutorReport | None = None) -> ExecutorReport:
    """Restore every moved entry of a batch. Never overwrites.

    Planned entries are reconciled against the disk first, so a crash
    between the move and the manifest update cannot hide a file.
    """
    report = report or ExecutorReport()
    batch = load_batch(config, batch_id)
    report.batch = batch

    if batch.purged:
        report.failed.append({"path": "*", "why": "batch was purged, nothing left to restore"})
        return report

    _reconcile_planned(batch, report)

    # Whole-directory atomic restore for folders moved with os.rename.
    atomic_folders: dict[str, list[BatchEntry]] = {}
    for entry in batch.entries:
        if entry.folder_root and entry.folder_quarantine_root and entry.status == "moved":
            atomic_folders.setdefault(entry.folder_root, []).append(entry)

    handled_atomic: set[int] = set()
    for froot, f_entries in atomic_folders.items():
        fqroot = f_entries[0].folder_quarantine_root
        if os.path.lexists(froot):
            for fe in f_entries:
                report.conflicts.append(fe.original_path)
                handled_atomic.add(id(fe))
            continue
        if os.path.islink(fqroot) or not os.path.isdir(fqroot):
            for fe in f_entries:
                report.failed.append({"path": fe.original_path,
                                      "why": "quarantined folder is missing"})
                handled_atomic.add(id(fe))
            continue
        bad = False
        for fe in f_entries:
            if not _digest_matches(fe.quarantine_path, fe):
                report.failed.append({"path": fe.original_path,
                                      "why": "quarantined copy failed digest check"})
                bad = True
        if bad:
            for fe in f_entries:
                handled_atomic.add(id(fe))
            continue
        try:
            os.makedirs(os.path.dirname(froot), exist_ok=True)
            os.rename(fqroot, froot)
            _fsync_dir(os.path.dirname(froot))
            _fsync_dir(os.path.dirname(fqroot))
            for fe in f_entries:
                fe.status = "restored"
                report.restored.append(fe.original_path)
                handled_atomic.add(id(fe))
        except OSError as exc:
            for fe in f_entries:
                report.failed.append({"path": fe.original_path,
                                      "why": f"folder restore failed: {exc}"})
                handled_atomic.add(id(fe))

    # Legacy per-file folder entries (no folder_quarantine_root) still recreate
    # their folder root before restoring individual files.
    legacy_folder_roots = {e.folder_root for e in batch.entries
                           if e.folder_root and not e.folder_quarantine_root
                           and e.status != "planned"}
    for root in legacy_folder_roots:
        try:
            os.makedirs(root, exist_ok=True)
        except OSError:
            pass

    for entry in batch.entries:
        if entry.status != "moved" or id(entry) in handled_atomic:
            continue
        src = entry.quarantine_path
        dst = entry.original_path

        if os.path.exists(dst) or os.path.islink(dst):
            report.conflicts.append(dst)
            continue

        try:
            st = os.lstat(src)
        except OSError:
            report.failed.append({"path": dst, "why": "quarantined copy is missing"})
            continue
        if not os.path.isfile(src) or os.path.islink(src) or st.st_size != entry.size:
            report.failed.append({"path": dst, "why": "quarantined copy changed size"})
            continue
        if compute_sha256(src) != entry.sha256:
            report.failed.append({"path": dst, "why": "quarantined copy failed digest check"})

            continue

        try:
            parent = os.path.dirname(dst)
            os.makedirs(parent, exist_ok=True)
            _publish_without_overwrite(src, dst, entry.sha256, entry.size)
            os.unlink(src)
            _fsync_dir(parent)
            entry.status = "restored"
            report.restored.append(dst)
        except FileExistsError:
            report.conflicts.append(dst)
        except OSError as exc:
            if os.path.exists(dst) and os.path.exists(src):
                try:
                    os.unlink(dst)
                except OSError:
                    pass
            report.failed.append({"path": dst, "why": f"restore failed: {exc}"})

    save_batch(config, batch)
    return report


# ---------------------------------------------------------------------------
# Purge
# ---------------------------------------------------------------------------

PURGE_PHRASE = "PURGE"


def purge_batch(config, batch_id: str, confirm_input) -> dict:
    """Permanently delete a quarantined batch. Human typed confirmation.

    ``confirm_input`` is a callable returning the typed phrase, wired to
    stdin by the CLI. Refuses when stdin is not a terminal, so an agent
    running the CLI from a pipe can never purge. This is deliberate: the
    agent never runs purge.
    """
    batch = load_batch(config, batch_id)
    if batch.purged:
        return {"ok": False, "why": "batch already purged"}

    moved_paths = [e.quarantine_path for e in batch.entries if e.status == "moved"]
    if not moved_paths:
        return {"ok": False, "why": "nothing moved in this batch, nothing to purge"}

    import sys

    if not sys.stdin.isatty():
        return {
            "ok": False,
            "why": "purge needs a typed confirmation in your own terminal",
        }

    expected = f"{PURGE_PHRASE} {batch_id}"
    print(f"This permanently deletes {len(moved_paths)} quarantined files.")
    print("Quarantine does not free disk space on the same drive until you purge.")
    print(f"Type exactly: {expected}")
    typed = (confirm_input() or "").strip()
    if typed != expected:
        return {"ok": False, "why": "confirmation phrase did not match, nothing deleted"}

    deleted = 0
    failed = 0
    root_real = os.path.realpath(config.quarantine_root)
    purged_fqroots: set[str] = set()
    for entry in batch.entries:
        if entry.status != "moved":
            continue
        if entry.folder_quarantine_root:
            fqroot = entry.folder_quarantine_root
            if fqroot in purged_fqroots:
                deleted += 1
                continue
            inside = os.path.realpath(fqroot).startswith(root_real + os.sep)
            if not inside or os.path.islink(fqroot) or not os.path.isdir(fqroot):
                failed += 1
                continue
            try:
                _remove_tree_no_follow(fqroot)
                purged_fqroots.add(fqroot)
                deleted += 1
            except OSError:
                failed += 1
            continue
        qp = entry.quarantine_path
        # Component check: only files inside the quarantine tree of this
        # config may ever be purged.
        inside = os.path.realpath(qp).startswith(root_real + os.sep)
        if not inside or not os.path.isfile(qp) or os.path.islink(qp):
            failed += 1
            continue
        try:
            os.unlink(qp)
            deleted += 1
        except OSError:
            failed += 1

    if failed == 0:
        batch.purged = True
        save_batch(config, batch)
    return {"ok": failed == 0, "deleted": deleted, "failed": failed,
            "batch_id": batch_id}


def verify_batch(config, batch_id: str) -> dict:
    """Read only check: every moved entry still matches its manifest.

    Planned entries are reconciled against the disk in report form only:
    verify names the interrupted state and never changes a thing.
    """
    batch = load_batch(config, batch_id)
    problems = []
    interrupted = []
    checked = 0
    for entry in batch.entries:
        if entry.status not in ("moved", "restored", "planned"):
            continue
        if entry.status == "planned":
            state = _planned_disk_state(entry)
            interrupted.append({
                "path": entry.original_path,
                "state": state,
                "why": _INTERRUPTED_WHY[state],
            })
            if state == ST_LOST:
                problems.append({"path": entry.original_path, "why": "missing"})
            elif state == ST_MISMATCH:
                problems.append({
                    "path": entry.original_path,
                    "why": "digest mismatch on the planned entry's quarantine copy",
                })
            continue
        checked += 1
        path = entry.quarantine_path
        if entry.status == "restored":
            path = entry.original_path
        if batch.purged and entry.status == "moved":
            continue
        try:
            st = os.lstat(path)
        except OSError:
            problems.append({"path": path, "why": "missing"})
            continue
        if st.st_size != entry.size or not os.path.isfile(path):
            problems.append({"path": path, "why": "size mismatch"})
            continue
        if compute_sha256(path) != entry.sha256:
            problems.append({"path": path, "why": "digest mismatch"})
    # Flag any partially moved folder so a crashed or interrupted partial move
    # is never reported clean.
    folder_groups: dict[str, list[BatchEntry]] = {}
    for entry in batch.entries:
        if entry.folder_root:
            folder_groups.setdefault(entry.folder_root, []).append(entry)
    for froot, f_entries in folder_groups.items():
        statuses = {e.status for e in f_entries}
        if "moved" in statuses and len(statuses) > 1:
            problems.append({
                "path": froot,
                "why": "partially moved folder: run restore to roll back",
            })

    return {
        "batch_id": batch_id,
        "checked": checked,
        "problems": problems,
        "interrupted": interrupted,
        "purged": batch.purged,
    }
