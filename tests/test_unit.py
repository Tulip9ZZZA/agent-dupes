"""Unit tests for the scanner, executor details, and the swipe server."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentdupes.config import Config  # noqa: E402
from agentdupes.executor import purge_batch, quarantine_approved, verify_batch  # noqa: E402
from agentdupes.hash import sniff_type  # noqa: E402
from agentdupes.propose import bind_decisions, build_proposals  # noqa: E402
from agentdupes.scanner import Scanner, git_repo_state  # noqa: E402
from agentdupes.server import SwipeServer  # noqa: E402
from agentdupes.types import APPROVE, Decision, ScanSession, write_json_atomic  # noqa: E402
from tests.fixtures import make_fixture_home  # noqa: E402


class ScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-scan-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def test_git_states(self) -> None:
        from tests.fixtures import make_git_repo

        base = os.path.join(self.root, "repos")
        make_git_repo(os.path.join(base, "clean"), "clean")
        make_git_repo(os.path.join(base, "dirty"), "dirty")
        make_git_repo(os.path.join(base, "unpushed"), "unpushed")
        self.assertEqual(git_repo_state(os.path.join(base, "clean")), "clean")
        self.assertEqual(git_repo_state(os.path.join(base, "dirty")), "dirty")
        self.assertEqual(git_repo_state(os.path.join(base, "unpushed")), "unpushed")
        self.assertEqual(git_repo_state(base), "")

    def test_duplicates_and_hardlinks(self) -> None:
        home = os.path.join(self.root, "home")
        os.makedirs(os.path.join(home, "d"))
        p1 = os.path.join(home, "d", "a.bin")
        p2 = os.path.join(home, "d", "b.bin")
        with open(p1, "wb") as fh:
            fh.write(b"same")
        os.link(p1, p2)  # hardlink, not a copy
        session = Scanner().scan_roots([home])
        self.assertFalse(session.facts[p1].is_duplicate,
                         "one inode with two links is not two copies")

    def test_duplicate_copies_marked(self) -> None:
        home = make_fixture_home(self.root)
        session = Scanner().scan_roots([home])
        blobs = [f for f in session.facts.values()
                 if f.is_duplicate and "blob" in f.path]
        self.assertEqual(len(blobs), 3)
        digests = {f.duplicate_group for f in blobs}
        self.assertEqual(len(digests), 1)

    def test_sniff(self) -> None:
        home = make_fixture_home(self.root)
        session = Scanner().scan_roots([home])
        png = session.fact_for(os.path.join(home, "Pictures/vacation.png"))
        self.assertEqual(png.file_type, "image/png")
        db = session.fact_for(os.path.join(home, "Documents/inventory.sqlite"))
        self.assertIn("sqlite", db.file_type)
        self.assertEqual(sniff_type(os.path.join(home, "Documents/notes.txt")), "")

    def test_allocated_size(self) -> None:
        home = os.path.join(self.root, "home")
        os.makedirs(home)
        path = os.path.join(home, "f.bin")
        with open(path, "wb") as fh:
            fh.write(b"x" * 4096)
        session = Scanner().scan_roots([home])
        self.assertGreaterEqual(session.facts[path].allocated_size, 4096)


class ExecutorDetails(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-exec-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        self.config = Config()
        self.config.ensure_dirs()
        self.home = make_fixture_home(self.root)
        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        self.session = session

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _approve_first(self):
        proposal = next(p for p in self.session.proposals if p.category == "installer")
        self.session.decisions.append(Decision(proposal_id=proposal.id,
                                               proposal_digest=proposal.digest,
                                               kind=APPROVE, timestamp=""))
        # Mirror the swipe app: confirm the review before binding.
        self.session.confirmed_at = self.session.confirmed_at or "2026-01-01T00:00:00Z"
        approved, refusals = bind_decisions(self.session, self.session.decisions)
        self.assertEqual(refusals, [])
        return approved

    def test_never_overwrites_existing_destination(self) -> None:
        approved = self._approve_first()
        report = quarantine_approved(self.config, approved)
        self.assertEqual(len(report.moved), 1)
        # Put the file back (aged so it is not flagged in use) and quarantine
        # again: unique destination, no clobber.
        with open(approved[0].path, "wb") as fh:
            fh.write(b"recreated")
        past = time.time() - 3 * 86400
        os.utime(approved[0].path, (past, past))
        session2 = Scanner().scan_roots([self.home])
        build_proposals(session2)
        proposal = next(p for p in session2.proposals if p.category == "installer")
        session2.decisions.append(Decision(proposal_id=proposal.id,
                                           proposal_digest=proposal.digest,
                                           kind=APPROVE, timestamp=""))
        # Mirror the swipe app: confirm the review before binding.
        session2.confirmed_at = "2026-01-01T00:00:00Z"
        approved2, _ = bind_decisions(session2, session2.decisions)
        report2 = quarantine_approved(self.config, approved2)
        self.assertEqual(len(report2.moved), 1)
        self.assertNotEqual(report.batch.entries[0].quarantine_path,
                            report2.batch.entries[0].quarantine_path)

    def test_verify_reports_digest_mismatch(self) -> None:
        approved = self._approve_first()
        report = quarantine_approved(self.config, approved)
        entry = report.batch.entries[0]
        with open(entry.quarantine_path, "r+b") as fh:
            fh.write(b"TAMPERED!")
        check = verify_batch(self.config, report.batch.batch_id)
        self.assertEqual(len(check["problems"]), 1)
        self.assertEqual(check["problems"][0]["why"], "digest mismatch")

    def test_purge_refuses_without_tty(self) -> None:
        approved = self._approve_first()
        report = quarantine_approved(self.config, approved)
        batch_id = report.batch.batch_id
        result = purge_batch(self.config, batch_id, lambda: f"PURGE {batch_id}")
        self.assertFalse(result["ok"])
        self.assertIn("typed confirmation", result["why"])

    def test_purge_needs_exact_phrase(self) -> None:
        approved = self._approve_first()
        report = quarantine_approved(self.config, approved)
        batch_id = report.batch.batch_id
        # Pretend to be a terminal by faking isatty.
        import io

        fake_stdin = io.StringIO(f"PURGE {batch_id}\n")
        fake_stdin.isatty = lambda: True
        with unittest.mock.patch("sys.stdin", fake_stdin):
            result = purge_batch(self.config, batch_id, fake_stdin.readline)
        self.assertTrue(result["ok"], result)
        check = verify_batch(self.config, batch_id)
        self.assertTrue(check["purged"])


class SwipeServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-srv-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        self.home = make_fixture_home(self.root)
        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        self.session_path = os.path.join(self.root, "session.json")
        write_json_atomic(self.session_path, session.to_json(include_facts=True))
        self.server = SwipeServer(self.session_path)
        from http.server import ThreadingHTTPServer
        from agentdupes.server import Handler

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        Handler.app_server = self.server
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def get(self, path: str, host: str | None = None):
        req = urllib.request.Request(self.base + path)
        if host:
            req.add_unredirected_header("Host", host)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_token_and_host_enforced(self) -> None:
        status, _ = self.get("/")
        self.assertEqual(status, 403, "no token, no page")
        status, _ = self.get(f"/?t={self.server.token}", host="evil.example.com")
        self.assertEqual(status, 403, "foreign Host header, no page")
        status, body = self.get(f"/?t={self.server.token}", host=f"127.0.0.1:{self.port}")
        self.assertEqual(status, 200)
        self.assertIn(b"AgentDupes", body)

    def test_html_contains_no_file_names(self) -> None:
        status, body = self.get(f"/?t={self.server.token}", host=f"127.0.0.1:{self.port}")
        self.assertEqual(status, 200)
        self.assertNotIn(b"id_rsa", body)
        self.assertNotIn(b"vacation", body)
        self.assertNotIn(b"Downloads", body)

    def test_api_state_and_decision_flow(self) -> None:
        token = self.server.token
        status, body = self.get(f"/api/state?t={token}", host=f"127.0.0.1:{self.port}")
        self.assertEqual(status, 200)
        state = json.loads(body)
        self.assertTrue(state["cards"])
        card = state["cards"][0]

        req = urllib.request.Request(
            self.base + f"/api/decision?t={token}",
            data=json.dumps({"kind": "approve",
                             "proposal_ids": [{"id": card["id"],
                                               "digest": card["digest"]}]}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req) as r:
            after = json.loads(r.read())
        self.assertEqual(after["totals"]["approved_items"] >= 1, True)
        # Persisted to disk immediately: closing the tab loses nothing.
        session = ScanSession.load(self.session_path)
        self.assertTrue(session.decisions)

    def test_decision_for_unknown_proposal_refused(self) -> None:
        token = self.server.token
        req = urllib.request.Request(
            self.base + f"/api/decision?t={token}",
            data=json.dumps({"kind": "approve",
                             "proposal_ids": [{"id": "nope",
                                               "digest": "0" * 64}]}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(req)
            self.fail("expected 400")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 400)

    def test_group_swipe_and_undo(self) -> None:
        token = self.server.token
        _, body = self.get(f"/api/state?t={token}", host=f"127.0.0.1:{self.port}")
        state = json.loads(body)
        group = next((c for c in state["cards"] if c["kind"] == "group"), None)
        if group:
            req = urllib.request.Request(
                self.base + f"/api/decision?t={token}",
                data=json.dumps({"kind": "approve",
                                 "proposal_ids": group["proposal_ids"]}).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req) as r:
                after = json.loads(r.read())
            decided_group = group["id"] in after["decided_cards"]
            self.assertTrue(decided_group)
            req = urllib.request.Request(
                self.base + f"/api/undo?t={token}", data=b"{}", method="POST",
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req) as r:
                undone = json.loads(r.read())
            self.assertNotIn(group["id"], undone["decided_cards"])

    def test_duplicate_keeper_is_from_same_group(self) -> None:
        """Regression: a duplicate card once showed a keeper from another
        duplicate group. The keeper must share the content digest."""
        session = ScanSession.load(self.session_path)
        from agentdupes.server import build_cards

        cards = build_cards(session)
        for card in cards:
            if card["kind"] != "duplicate":
                continue
            groups = set()
            for item in card["items"]:
                fact = session.fact_for(item["path"])
                groups.add(fact.duplicate_group)
            self.assertEqual(len(groups), 1,
                             f"card mixes duplicate groups: {groups}")
            keeper = next(i for i in card["items"] if i["keeper"])
            # The keeper is not one of the items being moved.
            for item in card["items"]:
                if not item["keeper"]:
                    self.assertNotEqual(item["path"], keeper["path"])

    def test_thumb_whitelist(self) -> None:
        token = self.server.token
        png = os.path.join(self.home, "Pictures/vacation.png")
        status, body = self.get(f"/api/thumb?t={token}&p={urllib.parse.quote(png)}",
                                host=f"127.0.0.1:{self.port}")
        self.assertEqual(status, 200)
        self.assertEqual(body[:4], b"\x89PNG")
        # Not an image: refused.
        txt = os.path.join(self.home, "Documents/notes.txt")
        status, _ = self.get(f"/api/thumb?t={token}&p={urllib.parse.quote(txt)}",
                             host=f"127.0.0.1:{self.port}")
        self.assertEqual(status, 404)
        # Not in the scan: refused.
        status, _ = self.get(f"/api/thumb?t={token}&p=/etc/passwd",
                             host=f"127.0.0.1:{self.port}")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
