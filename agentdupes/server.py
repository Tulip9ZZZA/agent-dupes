"""The swipe app server.

Security posture, enforced here and in app.html together:

- Binds to 127.0.0.1 only. The app is for the human on this machine.
- Every request carries a per-session random token; API calls send it as a
  header, links carry it in the query.
- The Host header must name this server on this loopback port, so a page
  on another origin cannot trick a browser into driving it.
- File names and evidence cross the wire as JSON values and are drawn with
  textContent in the app. Nothing from the scan is ever embedded in HTML.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .config import Config
from .executor import quarantine_approved, restore_batch
from .policy import honest_reclaim_bytes
from .propose import bind_decisions, build_proposals
from .types import (
    APPROVE,
    DECISION_KINDS,
    Decision,
    Proposal,
    ScanSession,
    write_json_atomic,
)

_THUMB_EXTS = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
               ".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp"}
_THUMB_MAX_BYTES = 8 * 1024 * 1024
_RAW_BYTES_RE = re.compile(r"\b(\d+)\s+(?:bytes|B)\b")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fmt_bytes(n: int) -> str:
    """Format byte counts using KB, MB, GB, or TB (never raw bytes)."""
    val = abs(int(n))
    if val == 0:
        return "0 KB"
    if val < 1024:
        return "< 1 KB"
    size = float(val) / 1024.0
    for unit in ("KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TB"


def _humanize_bytes_text(text: str) -> str:
    if not text:
        return text
    return _RAW_BYTES_RE.sub(lambda m: _fmt_bytes(int(m.group(1))), text)


GROUP_TITLES = {
    "caches": "App caches",
    "builds": "Project build files",
    "installers": "Downloaded installers",
    "duplicates": "Duplicate files",
}

GROUP_REASONS = {
    "caches": "Temporary files that apps and package managers rebuild on their own.",
    "builds": "Generated build output and dependencies recreated on the next build.",
    "installers": "Setup programs and disk images left in Downloads after installing apps.",
    "duplicates": "Exact copies of files you already keep in another folder.",
}


def _folder_display_name(path: str) -> str:
    base = os.path.basename(path)
    parent = os.path.basename(os.path.dirname(path))
    if parent:
        return f"{parent}/{base}"
    return base


def build_cards(session: ScanSession) -> list[dict]:
    """Swipe cards from gate-approved proposals.

    Safe tier proposals are grouped so one swipe decides a whole group and
    the list can be opened. Duplicates become cards showing both copies
    with the keeper marked. Caution and Inspect items are one card each.
    """
    cards: list[dict] = []
    groups: dict[str, dict] = {}

    for proposal in session.proposals:
        first_fact = session.fact_for(proposal.paths[0]) if proposal.paths else None
        if first_fact is not None and first_fact.kind == "dir" \
                and proposal.item_ids:
            # A folder proposed as one thing: one card, total size, count.
            files = [session.fact_for(p) for p in proposal.item_ids]
            files = [f for f in files if f is not None]
            total = sum(f.size for f in files)
            items = [{
                "path": first_fact.path,
                "name": os.path.basename(first_fact.path),
                "size": total,
                "size_text": _fmt_bytes(total),
                "is_image": False,
                "keeper": False,
                "note": f"{len(files)} files in one folder",
            }]
            cards.append({
                "id": proposal.id,
                "digest": proposal.digest,
                "kind": "single",
                "title": _folder_display_name(first_fact.path),
                "tier": proposal.tier,
                "category": proposal.category,
                "reason": _humanize_bytes_text(proposal.reason),
                "what_breaks": _humanize_bytes_text(proposal.what_breaks),
                "how_to_restore": _humanize_bytes_text(proposal.how_to_restore),
                "evidence": [_humanize_bytes_text(e) for e in proposal.evidence],
                "agent_explained": proposal.agent_explained,
                "items": items,
                "total_size": total,
                "total_size_text": _fmt_bytes(total),
            })
            continue
        items = []
        for path in proposal.paths:
            fact = session.fact_for(path)
            if fact is None:
                continue
            items.append({
                "path": fact.path,
                "name": os.path.basename(fact.path),
                "size": fact.size,
                "size_text": _fmt_bytes(fact.size),
                "is_image": os.path.splitext(fact.path)[1].lower() in _THUMB_EXTS
                            and fact.size <= _THUMB_MAX_BYTES,
                "keeper": False,
                "note": fact.note,
            })
        if not items:
            continue

        if proposal.category == "duplicate":
            keeper_path = _duplicate_keeper(session, proposal)
            if keeper_path:
                keeper_fact = session.fact_for(keeper_path)
                if keeper_fact is not None:
                    items.insert(0, {
                        "path": keeper_fact.path,
                        "name": os.path.basename(keeper_fact.path),
                        "size": keeper_fact.size,
                        "size_text": _fmt_bytes(keeper_fact.size),
                        "is_image": os.path.splitext(keeper_fact.path)[1].lower()
                                    in _THUMB_EXTS and keeper_fact.size <= _THUMB_MAX_BYTES,
                        "keeper": True,
                        "note": keeper_fact.note,
                    })
            extras = sum(1 for i in items if not i["keeper"])
            first_name = items[0]["name"]
            dup_title = (
                f"Extra copy of {first_name}"
                if extras == 1
                else f"{extras} extra copies of {first_name}"
            )
            dup_size = sum(i["size"] for i in items if not i["keeper"])
            cards.append({
                "id": proposal.id,
                "digest": proposal.digest,
                "kind": "duplicate",
                "title": dup_title,
                "tier": proposal.tier,
                "category": proposal.category,
                "reason": _humanize_bytes_text(proposal.reason),
                "what_breaks": _humanize_bytes_text(proposal.what_breaks),
                "how_to_restore": _humanize_bytes_text(proposal.how_to_restore),
                "evidence": [_humanize_bytes_text(e) for e in proposal.evidence],
                "agent_explained": proposal.agent_explained,
                "items": items,
                "keeper": keeper_path,
                "total_size": dup_size,
                "total_size_text": _fmt_bytes(dup_size),
            })
            continue

        if proposal.tier == "safe" and proposal.group:
            key = proposal.group
            entry = groups.setdefault(key, {
                "id": f"group-{key}",
                "digest": "",
                "kind": "group",
                "title": GROUP_TITLES.get(key, f"{key.capitalize()} files"),
                "tier": proposal.tier,
                "category": key,
                "reason": GROUP_REASONS.get(key, _humanize_bytes_text(proposal.reason)),
                "what_breaks": _humanize_bytes_text(proposal.what_breaks),
                "how_to_restore": _humanize_bytes_text(proposal.how_to_restore),
                "evidence": [],
                "items": [],
                "proposal_ids": [],
                "total_size": 0,
                "total_size_text": "",
            })
            entry["items"].extend(items)
            entry["evidence"].extend(
                _humanize_bytes_text(e) for e in proposal.evidence[:2]
            )
            entry["proposal_ids"].append({
                "id": proposal.id,
                "digest": proposal.digest,
            })
            entry["total_size"] += sum(i["size"] for i in items)
            entry["total_size_text"] = _fmt_bytes(entry["total_size"])
            continue

        total_sz = sum(i["size"] for i in items)
        cards.append({
            "id": proposal.id,
            "digest": proposal.digest,
            "kind": "single",
            "title": items[0]["name"],
            "tier": proposal.tier,
            "category": proposal.category,
            "reason": _humanize_bytes_text(proposal.reason),
            "what_breaks": _humanize_bytes_text(proposal.what_breaks),
            "how_to_restore": _humanize_bytes_text(proposal.how_to_restore),
            "evidence": [_humanize_bytes_text(e) for e in proposal.evidence],
            "agent_explained": proposal.agent_explained,
            "items": items,
            "total_size": total_sz,
            "total_size_text": _fmt_bytes(total_sz),
        })

    cards.extend(groups.values())
    # Show riskiest tiers first so attention goes where the doubt is.
    order = {"inspect": 0, "caution": 1, "safe": 2}
    cards.sort(key=lambda c: (order[c["tier"]], c["kind"] == "group"))
    return cards


def _duplicate_keeper(session: ScanSession, proposal) -> str:
    """Keeper of a duplicate proposal: the oldest copy in the SAME group
    that is not itself being proposed."""
    first = session.fact_for(proposal.paths[0]) if proposal.paths else None
    if first is None or not first.duplicate_group:
        return ""
    best_path, best_key = "", None
    for fact in session.facts.values():
        if fact.is_duplicate and fact.duplicate_group == first.duplicate_group \
                and fact.kind == "file" and not fact.note \
                and fact.path not in proposal.paths:
            key = (fact.mtime_ns, len(fact.path))
            if best_key is None or key < best_key:
                best_path, best_key = fact.path, key
    return best_path


class SwipeServer:
    def __init__(self, session_path: str) -> None:
        self.session_path = session_path
        self.session = ScanSession.load(session_path)
        if not self.session.proposals:
            build_proposals(self.session)
        self.token = secrets.token_urlsafe(24)
        self.lock = threading.Lock()
        self.last_batch_id: str = ""
        self.last_quarantine: dict | None = None
        self.last_restore: dict | None = None

    # -- helpers -------------------------------------------------------

    def persist(self) -> None:
        write_json_atomic(self.session_path, self.session.to_json(include_facts=True))

    def decision_map(self) -> dict[str, str]:
        return {d.proposal_id: d.kind for d in self.session.decisions}

    def totals(self) -> dict:
        approved_ids = {d.proposal_id for d in self.session.decisions if d.kind == APPROVE}
        approved_paths: list[str] = []
        move_bytes = 0
        for proposal in self.session.proposals:
            if proposal.id in approved_ids:
                fact0 = self.session.fact_for(proposal.paths[0]) \
                    if proposal.paths else None
                if fact0 is not None and fact0.kind == "dir":
                    paths = list(proposal.item_ids)
                else:
                    paths = list(proposal.paths)
                approved_paths.extend(paths)
                move_bytes += sum(
                    f.size for p in paths
                    if (f := self.session.fact_for(p)) is not None
                )
        reclaim = honest_reclaim_bytes(approved_paths, self.session)
        return {
            "approved_proposals": len(approved_ids),
            "approved_items": len(approved_paths),
            "move_bytes": move_bytes,
            "move_bytes_text": _fmt_bytes(move_bytes),
            "reclaim_bytes_after_purge": reclaim,
            "reclaim_text": _fmt_bytes(reclaim),
        }

    def state_payload(self) -> dict:
        decided = self.decision_map()
        cards = build_cards(self.session)
        decided_cards = []
        for card in cards:
            if card["kind"] == "group":
                ids = [p["id"] for p in card["proposal_ids"]]
                if ids and all(i in decided for i in ids):
                    decided_cards.append(card["id"])
            elif card["id"] in decided:
                decided_cards.append(card["id"])
        return {
            "cards": cards,
            "decisions": decided,
            "decisions_order": [d.proposal_id for d in self.session.decisions],
            "decided_cards": decided_cards,
            "totals": self.totals(),
            "confirmed_at": self.session.confirmed_at,
            "quarantine": self.last_quarantine,
            "restore": self.last_restore,
            "roots": self.session.roots,
            "unexamined": self.session.unexamined,
            "session_path": self.session_path,
            "privacy": "file names and paths from this scan were shown to your "
                       "model provider only if the agent read the scan output. "
                       "This app itself talks only to 127.0.0.1.",
        }

    # -- request handling ------------------------------------------------

    def handle(self, handler: "Handler") -> None:
        parsed = urlparse(handler.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if handler.command == "GET" and path == "/":
            if query.get("t", [""])[0] != self.token:
                return handler.send_error(403, "bad token")
            if not self._host_ok(handler):
                return handler.send_error(403, "bad host")
            return handler.send_html(APP_HTML)

        if not self._host_ok(handler):
            return handler.send_error(403, "bad host")
        if query.get("t", [""])[0] != self.token \
                and handler.headers.get("X-AgentDupes-Token") != self.token:
            return handler.send_error(403, "bad token")

        if handler.command == "GET" and path == "/api/state":
            return handler.send_json(self.state_payload())

        if handler.command == "POST" and path == "/api/decision":
            body = handler.read_json_body()
            return self._api_decision(handler, body)

        if handler.command == "POST" and path == "/api/undo":
            with self.lock:
                decisions = self.session.decisions
                if decisions:
                    # Undo a whole swipe: a group card records several
                    # decisions sharing one timestamp.
                    stamp = decisions[-1].timestamp
                    while decisions and decisions[-1].timestamp == stamp:
                        decisions.pop()
                    # The plan changed, so a confirmed review no longer
                    # describes it.
                    self.session.confirmed_at = ""
                    self.persist()
            return handler.send_json(self.state_payload())

        if handler.command == "POST" and path == "/api/confirm":
            with self.lock:
                if not self.session.confirmed_at:
                    self.session.confirmed_at = _now_iso()
                    self.persist()
            return handler.send_json(self.state_payload())

        if handler.command == "POST" and path == "/api/quarantine":
            return self._api_quarantine(handler)

        if handler.command == "POST" and path == "/api/restore":
            body = handler.read_json_body()
            return self._api_restore(handler, body)

        if handler.command == "GET" and path == "/api/thumb":
            return self._api_thumb(handler, query)

        handler.send_error(404, "not found")

    def _api_decision(self, handler: "Handler", body: dict) -> None:
        kind = str(body.get("kind", ""))
        if kind not in DECISION_KINDS:
            return handler.send_error(400, "unknown decision kind")
        listed = body.get("proposal_ids")
        if not isinstance(listed, list) or not listed:
            return handler.send_error(
                400, "proposal_ids must be a list of {id, digest} from the card")

        with self.lock:
            by_id = {p.id: p for p in self.session.proposals}
            # Decide exactly the ids and digests listed on the card, never
            # a wider set. A group card carries every proposal id and
            # digest it covers; anything not listed stays undecided, so a
            # Safe group card can never approve a raised Inspect item.
            targets: list[Proposal] = []
            for entry in listed:
                if not isinstance(entry, dict):
                    return handler.send_error(400, "bad proposal entry")
                proposal = by_id.get(str(entry.get("id", "")))
                if proposal is None:
                    return handler.send_error(400, "unknown proposal")
                if str(entry.get("digest", "")) != proposal.digest:
                    return handler.send_error(
                        400, "proposal changed since the card was drawn")
                targets.append(proposal)

            existing = {d.proposal_id for d in self.session.decisions}
            stamp = _now_iso()
            added = False
            for target in targets:
                if target.id in existing:
                    continue
                self.session.decisions.append(Decision(
                    proposal_id=target.id,
                    proposal_digest=target.digest,
                    kind=kind,
                    timestamp=stamp,
                ))
                added = True
            # Any decision change invalidates a confirmed review: what was
            # confirmed is no longer exactly what the session holds.
            if added and self.session.confirmed_at:
                self.session.confirmed_at = ""
            self.persist()

        return handler.send_json(self.state_payload())

    def _api_quarantine(self, handler: "Handler") -> None:
        with self.lock:
            if not self.session.confirmed_at:
                return handler.send_error(400, "confirm the review first")
            if self.last_quarantine is not None:
                return handler.send_json(self.state_payload())
            approved, refusals = bind_decisions(self.session, self.session.decisions)
            config = Config()
            if approved:
                report = quarantine_approved(config, approved)
                batch_id = report.batch.batch_id if report.batch else ""
                moved_bytes = (
                    sum(e.size for e in report.batch.entries if e.status == "moved")
                    if report.batch else 0
                )
                self.last_batch_id = batch_id
                self.last_quarantine = {
                    "batch_id": batch_id,
                    "moved_count": len(report.moved),
                    "moved_bytes": moved_bytes,
                    "moved_text": _fmt_bytes(moved_bytes),
                    "failed": report.failed,
                    "refusals": refusals,
                    "purge_command": f"agentdupes purge {batch_id}" if batch_id else "",
                }
            else:
                self.last_quarantine = {
                    "batch_id": "",
                    "moved_count": 0,
                    "moved_bytes": 0,
                    "moved_text": _fmt_bytes(0),
                    "failed": [],
                    "refusals": refusals,
                    "purge_command": "",
                }
        return handler.send_json(self.state_payload())

    def _api_restore(self, handler: "Handler", body: dict) -> None:
        with self.lock:
            batch_id = str(body.get("batch_id") or self.last_batch_id)
            if not batch_id or batch_id != self.last_batch_id:
                return handler.send_error(400, "unknown batch for this session")
            config = Config()
            report = restore_batch(config, batch_id)
            self.last_restore = {
                "batch_id": batch_id,
                "restored_count": len(report.restored),
                "conflicts": report.conflicts,
                "failed": report.failed,
                "reconciled": report.reconciled,
            }
        return handler.send_json(self.state_payload())

    def _api_thumb(self, handler: "Handler", query) -> None:
        raw = query.get("p", [""])[0]
        fact = self.session.fact_for(raw) if raw else None
        if fact is None or fact.kind != "file":
            return handler.send_error(404, "unknown file")
        ext = os.path.splitext(fact.path)[1].lower()
        if ext not in _THUMB_EXTS or fact.size > _THUMB_MAX_BYTES:
            return handler.send_error(404, "no thumbnail for this file")
        try:
            with open(fact.path, "rb") as fh:
                data = fh.read(_THUMB_MAX_BYTES + 1)
        except OSError:
            return handler.send_error(404, "unreadable")
        if len(data) > _THUMB_MAX_BYTES:
            return handler.send_error(404, "too large")
        handler.send_bytes(data, _THUMB_EXTS[ext])

    def _host_ok(self, handler: "Handler") -> bool:
        host = (handler.headers.get("Host") or "").lower()
        port = handler.server.server_address[1]
        return host in (f"127.0.0.1:{port}", f"localhost:{port}")


class Handler(BaseHTTPRequestHandler):
    server_version = "AgentDupes/0.1"
    app_server: SwipeServer = None  # set by serve_session

    def log_message(self, fmt, *args):  # quiet by default
        pass

    # -- senders ---------------------------------------------------------

    def send_html(self, html: str) -> None:
        self.send_bytes(html.encode("utf-8"), "text/html; charset=utf-8")

    def send_json(self, payload: dict) -> None:
        self.send_bytes(json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                        "application/json; charset=utf-8")

    def send_bytes(self, data: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 64 * 1024:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def do_GET(self) -> None:
        self.app_server.handle(self)

    def do_POST(self) -> None:
        self.app_server.handle(self)


def serve_session(session_path: str, port: int = 0, open_message: bool = True) -> int:
    server = SwipeServer(session_path)

    class Bound(ThreadingHTTPServer):
        daemon_threads = True

    httpd = Bound(("127.0.0.1", port), Handler)
    Handler.app_server = server
    actual_port = httpd.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/?t={server.token}"
    if open_message:
        print("AgentDupes swipe app: open this address in your browser")
        print(url)
        print("This server listens on 127.0.0.1 only and stops when you close it.")
        print("Confirm on the review screen to move approved files to quarantine.")
        sys.stdout.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


APP_HTML = ""  # loaded from app.html next to this file


def _load_app_html() -> None:
    global APP_HTML
    path = os.path.join(os.path.dirname(__file__), "app.html")
    with open(path, "r", encoding="utf-8") as fh:
        APP_HTML = fh.read()


_load_app_html()
