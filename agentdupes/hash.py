"""Content hashing and file fingerprinting.

The digest is the load-bearing safety value: a move is refused unless the
file still hashes to the digest recorded at scan time. An empty digest is
never treated as a match.
"""

from __future__ import annotations

import hashlib
import os

CHUNK = 1024 * 1024


def compute_sha256(path: str) -> str:
    """Stream a file through sha256. Raises OSError on unreadable files."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def stat_fingerprint(path: str) -> tuple[int, int]:
    """Return (size, mtime_ns) following the entry itself, not its target."""
    st = os.lstat(path)
    return st.st_size, st.st_mtime_ns


def verify_unchanged(path: str, size: int, mtime_ns: int, sha256: str) -> bool:
    """Re-verify size, mtime and digest right before a move.

    Returns False on any mismatch, on any read error, and when the recorded
    digest is empty. An empty recorded digest can never match.
    """
    if not sha256:
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not os.path.isfile(path) or os.path.islink(path):
        return False
    if st.st_size != size or st.st_mtime_ns != mtime_ns:
        return False
    try:
        return compute_sha256(path) == sha256
    except OSError:
        return False


# Magic byte sniffing for common file types. Standard library only.
_MAGIC = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"RIFF", "image/webp"),  # RIFF....WEBP, refined below
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x1f\x8b", "application/gzip"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
    (b"SQLite format 3\x00", "application/vnd.sqlite3"),
    (b"BM", "image/bmp"),
    (b"ID3", "audio/mpeg"),
    (b"OggS", "audio/ogg"),
    (b"ftyp", "video/mp4"),
)


def sniff_type(path: str) -> str:
    """Best effort content type from magic bytes. Returns "" when unknown."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except OSError:
        return ""
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "video/mp4"
    for magic, label in _MAGIC:
        if head.startswith(magic) and label != "video/mp4":
            return label
    return ""
