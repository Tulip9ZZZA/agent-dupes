"""Command line interface.

The CLI works without any LLM: scan, propose and report show what the rules
and the policy gate conclude on their own. Agent proposals are optional
input, validated at the gate like any other untrusted data.

Subcommands:

  scan       walk chosen roots, collect facts, save a session
  propose    build gate-approved proposals for an existing session
  gate       merge agent proposals from a JSON file through the gate
  serve      run the swipe app for the human
  decisions  show decisions recorded by the swipe app
  quarantine move approved items into quarantine (needs decisions)
  restore    restore a batch from its manifest
  verify     check a batch manifest against disk
  purge      permanently delete a purged-able batch (interactive only)
  report     summary, including what was not examined
  smoke      end-to-end self test in a temp directory
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .config import Config
from .executor import purge_batch, quarantine_approved, restore_batch, verify_batch
from .manifest import list_batches
from .policy import honest_reclaim_bytes
from .scanner import Scanner
from .types import APPROVE, Decision, ScanSession, write_json_atomic


def _load_session(path: str) -> ScanSession:
    return ScanSession.load(path)


def _print(data) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def cmd_scan(args) -> int:
    roots = [os.path.abspath(r) for r in args.roots]
    scanner = Scanner()
    session = scanner.scan_roots(roots)
    config = Config()
    config.ensure_dirs()
    session_path = os.path.join(config.session_dir, f"{args.name or 'scan'}.json")
    write_json_atomic(session_path, session.to_json(include_facts=True))
    summary = {
        "session": session_path,
        "roots": session.roots,
        "files": sum(1 for f in session.facts.values() if f.kind == "file"),
        "bytes": sum(f.size for f in session.facts.values() if f.kind == "file"),
        "duplicates": sum(1 for f in session.facts.values() if f.is_duplicate),
        "protected_seen": sum(1 for f in session.facts.values() if f.protected),
    }
    if args.json:
        _print(summary)
    else:
        for key, value in summary.items():
            print(f"{key}: {value}")
    return 0


def _unexamined_lines(entries: list) -> list[str]:
    """Plain lines for unexamined entries, dicts or legacy strings."""
    lines = []
    for u in entries:
        if isinstance(u, dict):
            size = f" ({u.get('size', 0)} bytes)" if u.get("size") else ""
            subject = u.get("path") or u.get("note", "")
            lines.append(f"{subject}{size}: {u.get('note', '')}"
                         if u.get("path") else f"{u.get('note', '')}{size}")
        else:
            lines.append(str(u))
    return lines


def cmd_propose(args) -> int:
    session = _load_session(args.session)
    from .propose import build_proposals

    proposals = build_proposals(session)
    write_json_atomic(args.session, session.to_json(include_facts=True))
    if args.json:
        _print({
            "proposals": [p.to_json() for p in proposals],
            "gate_log": session.gate_log,
            "unexamined": session.unexamined,
        })
    else:
        for p in proposals:
            print(f"[{p.tier.upper():7}] {p.category:14} {len(p.paths)} item(s)")
            print(f"          {p.reason}")
            if p.evidence:
                print(f"          evidence: {'; '.join(p.evidence)}")
        if session.unexamined:
            print("unexamined:")
            for line in _unexamined_lines(session.unexamined):
                print(f"  {line}")
    return 0


def cmd_gate(args) -> int:
    session = _load_session(args.session)
    from .propose import build_proposals, merge_agent_proposals

    build_proposals(session)
    with open(args.proposals, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    if isinstance(payload, dict):
        payload = payload.get("proposals", [])
    if not isinstance(payload, list):
        print("error: proposals file must be a JSON array", file=sys.stderr)
        return 2
    report = merge_agent_proposals(session, payload)
    write_json_atomic(args.session, session.to_json(include_facts=True))
    _print(report) if args.json else None
    if not args.json:
        print(f"accepted: {len(report['accepted'])}")
        for r in report["raised"]:
            print(f"raised: {r['proposal_id']} to {r['raised_to']} ({r['why']})")
        for r in report["rejected"]:
            print(f"rejected: {r.get('proposal_id', '?')}: {r['why']}")
    return 0


def cmd_decisions(args) -> int:
    session = _load_session(args.session)
    kinds = {}
    for d in session.decisions:
        kinds[d.kind] = kinds.get(d.kind, 0) + 1
    _print({"decisions": [d.to_json() for d in session.decisions], "counts": kinds})
    return 0


def cmd_quarantine(args) -> int:
    session = _load_session(args.session)
    from .propose import bind_decisions

    approved, refusals = bind_decisions(session, session.decisions)
    for refusal in refusals:
        print(f"refused: {refusal['proposal_id']}: {refusal['why']}", file=sys.stderr)
    if not approved:
        print("nothing approved to quarantine")
        return 1
    config = Config()
    report = quarantine_approved(config, approved)
    if report.batch is not None:
        print(f"batch: {report.batch.batch_id}")
    print(f"moved: {len(report.moved)}")
    for failure in report.failed:
        print(f"failed: {failure['path']}: {failure['why']}")
    if args.json:
        _print(report.to_json())
    return 0 if not report.failed else 1


def cmd_restore(args) -> int:
    config = Config()
    report = restore_batch(config, args.batch)
    print(f"restored: {len(report.restored)}")
    print(f"conflicts: {len(report.conflicts)}")
    for conflict in report.conflicts:
        print(f"  conflict, both files kept: {conflict}")
    for failure in report.failed:
        print(f"failed: {failure['path']}: {failure['why']}")
    for note in report.reconciled:
        print(f"reconciled: {note['path']}: {note['state']} ({note['action']})")
    if args.json:
        _print(report.to_json())
    return 0 if not report.failed else 1


def cmd_verify(args) -> int:
    result = verify_batch(Config(), args.batch)
    _print(result)
    return 0 if not result["problems"] else 1


def cmd_purge(args) -> int:
    result = purge_batch(Config(), args.batch, input)
    _print(result)
    return 0 if result.get("ok") else 1


def cmd_report(args) -> int:
    session = _load_session(args.session)
    from .propose import bind_decisions

    approved, refusals = bind_decisions(session, session.decisions)
    reclaim = honest_reclaim_bytes([a.path for a in approved], session)
    quarantine_bytes = sum(a.size for a in approved)
    summary = {
        "proposals": len(session.proposals),
        "approved_items": len(approved),
        "approved_bytes_move": quarantine_bytes,
        "approved_bytes_reclaim_after_purge": reclaim,
        "note": "quarantine does not free space on the same drive until purge",
        "refusals": refusals,
        "unexamined": session.unexamined,
    }
    _print(summary)
    return 0


def cmd_serve(args) -> int:
    from .server import serve_session

    serve_session(args.session, port=args.port)
    return 0


FOLDER_QUESTION = """Which folders should I look at?
  1 Downloads (default)
  2 Downloads plus caches and build output in your home folder
  3 Type the paths yourself
Choose 1, 2 or 3: """


def cmd_run(args) -> int:
    """The one sentence entry point: scan, open the swipe app, and after
    the human confirms, quarantine and report. No further commands."""
    import threading
    import time
    import webbrowser
    from http.server import ThreadingHTTPServer

    from .propose import bind_decisions, build_proposals
    from .server import Handler, SwipeServer

    roots = [os.path.abspath(r) for r in args.roots]
    if not roots:
        # The one question this whole tool asks.
        print(FOLDER_QUESTION, end="")
        choice = (input("") or "1").strip() or "1"
        home = os.path.expanduser("~")
        if choice == "1":
            roots = [os.path.join(home, "Downloads")]
        elif choice == "2":
            roots = [os.path.join(home, "Downloads"), home]
        elif choice == "3":
            raw = input("Paths, comma separated: ")
            roots = [os.path.abspath(p.strip()) for p in raw.split(",") if p.strip()]
        if not roots or not all(os.path.isdir(r) for r in roots):
            print("no existing folder chosen, nothing to do")
            return 1

    scanner = Scanner()
    session = scanner.scan_roots(roots)
    build_proposals(session)
    config = Config()
    config.ensure_dirs()
    session_path = os.path.join(config.session_dir, f"{args.name or 'run'}.json")
    write_json_atomic(session_path, session.to_json(include_facts=True))

    server = SwipeServer(session_path)

    class Bound(ThreadingHTTPServer):
        daemon_threads = True

    httpd = Bound(("127.0.0.1", args.port), Handler)
    Handler.app_server = server
    port = httpd.server_address[1]
    url = f"http://127.0.0.1:{port}/?t={server.token}"
    print("Scanning done. Opening the swipe app in your browser.")
    print(url)
    print("Swipe, confirm the review, and this command finishes the rest.")
    sys.stdout.flush()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        webbrowser.open(url)
    except Exception:
        pass  # no browser here: the printed URL still works

    try:
        while not server.session.confirmed_at:
            time.sleep(1)
    except KeyboardInterrupt:
        httpd.shutdown()
        print("Stopped before the review was confirmed: nothing moved.")
        return 1
    httpd.shutdown()

    if server.last_quarantine is not None:
        q = server.last_quarantine
        print(f"quarantined: {q['moved_count']} items ({q['moved_text']})")
        if q["batch_id"]:
            print("Quarantine does not free disk space on the same drive yet.")
            print(f"Restore everything: agentdupes restore {q['batch_id']}")
            print(f"When you are sure, run yourself: {q['purge_command']}")
        return 0 if not q["failed"] else 1

    approved, refusals = bind_decisions(server.session, server.session.decisions)
    for refusal in refusals:
        print(f"refused: {refusal['proposal_id']}: {refusal['why']}", file=sys.stderr)
    if not approved:
        print("nothing was approved, nothing moved")
        return 0
    report = quarantine_approved(config, approved)
    print(f"quarantined: {len(report.moved)} of {len(approved)} items")
    for failure in report.failed:
        print(f"failed: {failure['path']}: {failure['why']}")
    if report.batch is not None:
        print("Quarantine does not free disk space on the same drive yet.")
        print(f"Restore everything: agentdupes restore {report.batch.batch_id}")
        print(f"When you are sure, run yourself: agentdupes purge {report.batch.batch_id}")
    if args.json:
        _print(report.to_json())
    return 0 if not report.failed else 1


def cmd_smoke(args) -> int:
    from .smoke import run_smoke

    ok = run_smoke(verbose=not args.json)
    if args.json:
        _print({"smoke": "pass" if ok else "fail"})
    return 0 if ok else 1


def _json_parent() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--json", action="store_true", dest="json_sub",
                        default=False, help="machine readable output")
    return parent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentdupes",
        description="Investigate, propose, swipe, quarantine, restore. "
                    "The LLM advises, code decides, the human approves.",
    )
    parser.add_argument("--json", action="store_true", help="machine readable output")
    sub = parser.add_subparsers(dest="command", required=True)
    jp = _json_parent()

    p = sub.add_parser("scan", help="scan roots and save a session", parents=[jp])
    p.add_argument("roots", nargs="+", help="directories to scan")
    p.add_argument("--name", default="", help="session name")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("propose", help="build gate-approved proposals", parents=[jp])
    p.add_argument("session", help="session JSON path")
    p.set_defaults(func=cmd_propose)

    p = sub.add_parser("gate", help="merge agent proposals through the gate", parents=[jp])
    p.add_argument("session", help="session JSON path")
    p.add_argument("proposals", help="agent proposals JSON file")
    p.set_defaults(func=cmd_gate)

    p = sub.add_parser("serve", help="run the swipe app", parents=[jp])
    p.add_argument("session", help="session JSON path")
    p.add_argument("--port", type=int, default=0, help="port, 0 picks a free one")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("decisions", help="show recorded decisions", parents=[jp])
    p.add_argument("session", help="session JSON path")
    p.set_defaults(func=cmd_decisions)

    p = sub.add_parser("quarantine", help="quarantine approved items", parents=[jp])
    p.add_argument("session", help="session JSON path")
    p.set_defaults(func=cmd_quarantine)

    p = sub.add_parser("restore", help="restore a batch", parents=[jp])
    p.add_argument("batch", help="batch id")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("verify", help="verify a batch manifest", parents=[jp])
    p.add_argument("batch", help="batch id")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("purge", help="permanently delete a quarantined batch", parents=[jp])
    p.add_argument("batch", help="batch id")
    p.set_defaults(func=cmd_purge)

    p = sub.add_parser("report", help="summary with approved totals", parents=[jp])
    p.add_argument("session", help="session JSON path")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("run", help="scan, open the swipe app, quarantine "
                                    "after the human confirms", parents=[jp])
    p.add_argument("roots", nargs="*", default=[],
                   help="folders to scan; asked interactively when empty")
    p.add_argument("--name", default="run", help="session name")
    p.add_argument("--port", type=int, default=0, help="port, 0 picks a free one")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("smoke", help="end-to-end self test", parents=[jp])
    p.set_defaults(func=cmd_smoke)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # --json works before or after the subcommand.
    args.json = bool(getattr(args, "json", False) or getattr(args, "json_sub", False))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
