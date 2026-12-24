"""Benchmark: scan 100,000 generated files, report before optimizing.

Measures what the review asked for, in one run:

- wall time to generate the fixture, to scan, and to build proposals
- peak process memory (ru_maxrss) at each stage
- the session file size on disk

Everything happens in one temporary directory. Nothing touches a real
home. Run: python benchmarks/benchmark_scan.py [--count N] [--out FILE]
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentdupes.config import Config  # noqa: E402
from agentdupes.propose import build_proposals  # noqa: E402
from agentdupes.scanner import Scanner  # noqa: E402
from agentdupes.types import write_json_atomic  # noqa: E402

BUCKETS = [
    # (relative dir, share of files, unique content per file?)
    (".cache/pip/download/wheels", 0.20, False),
    (".npm/_cacache/index-v5", 0.10, False),
    ("projects/myapp/node_modules/left-pad", 0.20, False),
    ("projects/myapp/__pycache__", 0.10, False),
    ("Data/unknown", 0.30, True),
    ("Downloads/cache", 0.10, False),
]

CHUNK = 1024  # bytes per file


def _rss_kb() -> int:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def generate(root: str, count: int) -> tuple[str, float]:
    t0 = time.perf_counter()
    home = os.path.join(root, "home")
    old = time.time() - 3 * 86400
    made = 0
    dup_source = os.path.join(home, "Downloads/cache", "original.bin")
    for bucket_index, (rel, share, unique) in enumerate(BUCKETS):
        n = int(count * share)
        d = os.path.join(home, rel)
        os.makedirs(d, exist_ok=True)
        for i in range(n):
            if unique:
                # Unique content per file, including the file index so the
                # pattern never repeats across the whole run.
                prefix = f"{i:08d}".encode()
                data = prefix + bytes([(j) % 251 + 1
                                       for j in range(CHUNK - len(prefix))])
            else:
                # One stable content per bucket, so buckets stay separate
                # duplicate groups; only the dedicated dup bucket shares.
                data = (f"bucket{bucket_index} filler payload {i // 100} "
                        ).encode() * (CHUNK // 32)
            path = os.path.join(d, f"f{i:07d}.bin")
            with open(path, "wb") as fh:
                fh.write(data)
            made += 1
    # Ten exact duplicate copies of one source file.
    dup_dir = os.path.join(home, "Downloads/cache")
    os.makedirs(dup_dir, exist_ok=True)
    with open(dup_source, "wb") as fh:
        fh.write(b"identical payload for the benchmark " * (CHUNK // 36))
    made += 1
    for i in range(9):
        path = os.path.join(dup_dir, f"copy_{i:03d}.bin")
        with open(path, "wb") as fh:
            fh.write(b"identical payload for the benchmark " * (CHUNK // 36))
        made += 1
    # Age everything so nothing counts as in use.
    for dirpath, _dirs, files in os.walk(home):
        for name in files:
            p = os.path.join(dirpath, name)
            os.utime(p, (old, old))
    return home, made, time.perf_counter() - t0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=100_000)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    root = tempfile.mkdtemp(prefix="agentdupes-bench-")
    os.environ["AGENTDUPES_HOME"] = os.path.join(root, "data")
    Config().ensure_dirs()
    import tracemalloc

    home, made, gen_s = generate(root, args.count)

    tracemalloc.start()
    t0 = time.perf_counter()
    session = Scanner().scan_roots([home])
    scan_s = time.perf_counter() - t0
    current, scan_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss1 = _rss_kb()

    t1 = time.perf_counter()
    proposals = build_proposals(session)
    propose_s = time.perf_counter() - t1
    rss2 = _rss_kb()

    session_path = os.path.join(root, "session.json")
    write_json_atomic(session_path, session.to_json(include_facts=True))
    session_bytes = os.path.getsize(session_path)

    result = {
        "files_generated": made,
        "generate_seconds": round(gen_s, 2),
        "scan_seconds": round(scan_s, 2),
        "propose_seconds": round(propose_s, 2),
        "python_heap_peak_during_scan_mb": round(scan_peak / (1024 * 1024), 1),
        "rss_after_scan_mb": round(rss1 / 1024, 1),
        "rss_after_propose_mb": round(rss2 / 1024, 1),
        "session_file_mb": round(session_bytes / (1024 * 1024), 1),
        "session_file_bytes": session_bytes,
        "facts": len(session.facts),
        "proposals": len(session.proposals),
        "unexamined_entries": len(session.unexamined),
        "decisions": len(session.decisions),
    }
    print(json.dumps(result, indent=2))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
    shutil.rmtree(root, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
