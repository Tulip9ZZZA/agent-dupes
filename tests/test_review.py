"""Regression tests for the outside review findings.

One class per review item, in review order (P0, P1, P2, P3). Each test is
written to fail on the reviewed code and pass after the fix. Everything
runs inside temporary directories, never the real home.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentdupes.config import Config  # noqa: E402
from agentdupes.propose import build_proposals  # noqa: E402
from agentdupes.scanner import Scanner  # noqa: E402
from agentdupes.server import SwipeServer  # noqa: E402
from agentdupes.types import ScanSession, write_json_atomic  # noqa: E402
from tests.fixtures import make_git_repo, write  # noqa: E402


class ServerHarness(unittest.TestCase):
    """Boots a real SwipeServer on a loopback port, fixture data only."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-review-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        Config().ensure_dirs()
        self.home = self.build_home()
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
        self.host = f"127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def build_home(self) -> str:
        home = os.path.join(self.root, "home")
        # One clean Safe cache for the caches group.
        write(home, ".cache/pip/download/wheels-6/pkg.whl", b"wheel bytes" * 40)
        # Safe build output in a project without git trouble.
        write(home, "projects/myapp/package.json", b'{"name": "myapp"}\n')
        write(home, "projects/myapp/node_modules/left-pad/index.js",
              b"module code left-pad" * 10)
        # Build output inside a dirty repository: the gate must raise it.
        # Different content, so the two do not collapse into one duplicate
        # group and the build rule really classifies both.
        make_git_repo(os.path.join(home, "projects/dirtyapp"), "dirty")
        write(home, "projects/dirtyapp/node_modules/greedy/index.js",
              b"module code greedy" * 10)
        return home

    def request(self, path: str, payload: dict | None = None) -> tuple[int, dict]:
        url = self.base + path
        if payload is None:
            req = urllib.request.Request(url)
        else:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
        req.add_unredirected_header("Host", self.host)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            except (ValueError, UnicodeDecodeError):
                return e.code, {}

    def state(self) -> dict:
        status, body = self.request(f"/api/state?t={self.server.token}")
        assert status == 200, status
        return body


class TestReviewP0GroupSwipe(ServerHarness):
    """P0 item 1: a group swipe must decide exactly the proposal ids and
    digests listed on the card, never everything sharing the group key."""

    def _builds_card(self, state: dict) -> dict:
        return next(c for c in state["cards"]
                    if c["kind"] == "group" and c["category"] == "builds")

    def test_inspect_build_output_is_off_the_group_card(self) -> None:
        session = ScanSession.load(self.session_path)
        dirty = next(p for p in session.proposals
                     if "dirtyapp" in p.paths[0])
        self.assertEqual(dirty.tier, "inspect",
                         "fixture sanity: dirty repo build output is Inspect")

    def test_group_swipe_decides_only_card_ids(self) -> None:
        state = self.state()
        card = self._builds_card(state)
        on_card = [p["id"] for p in card["proposal_ids"]]
        session = ScanSession.load(self.session_path)
        for pid in on_card:
            self.assertNotIn("dirtyapp", pid, "precondition for this test")
        off_card = [p.id for p in session.proposals if p.id not in on_card]

        status, after = self.request(
            f"/api/decision?t={self.server.token}",
            {"kind": "approve", "proposal_ids": card["proposal_ids"]})
        self.assertEqual(status, 200, after)
        decided = set(after["decisions"])
        self.assertEqual(decided, set(on_card),
                         "the swipe must decide exactly the ids on the card")
        for hidden in off_card:
            self.assertNotIn(hidden, decided,
                             f"off-card proposal was approved: {hidden}")

    def test_group_swipe_never_reaches_hidden_inspect_items(self) -> None:
        """The reported bug: the reviewed server expanded group-builds to
        every proposal with that group, approving the Inspect item too."""
        state = self.state()
        card = self._builds_card(state)
        session = ScanSession.load(self.session_path)
        dirty = next(p for p in session.proposals if "dirtyapp" in p.paths[0])
        self.assertNotIn(dirty.id, [p["id"] for p in card["proposal_ids"]])

        status, _ = self.request(
            f"/api/decision?t={self.server.token}",
            {"proposal_id": card["id"], "kind": "approve"})
        self.assertEqual(status, 400,
                         "group-targeting by group key alone must be refused")
        fresh = ScanSession.load(self.session_path)
        self.assertFalse(any(d.proposal_id == dirty.id for d in fresh.decisions),
                         "the Inspect item was approved by the Safe card")

    def test_stale_digest_on_the_card_is_refused(self) -> None:
        state = self.state()
        card = self._builds_card(state)
        stale = [{"id": p["id"], "digest": "0" * 64} for p in card["proposal_ids"]]
        status, _ = self.request(
            f"/api/decision?t={self.server.token}",
            {"kind": "approve", "proposal_ids": stale})
        self.assertEqual(status, 400, "a stale digest must not approve anything")
        fresh = ScanSession.load(self.session_path)
        self.assertEqual(fresh.decisions, [])

    def test_single_card_sends_its_own_digest(self) -> None:
        state = self.state()
        card = next(c for c in state["cards"] if c["kind"] == "single")
        status, after = self.request(
            f"/api/decision?t={self.server.token}",
            {"kind": "approve", "proposal_ids": [{"id": card["id"],
                                                  "digest": card["digest"]}]})
        self.assertEqual(status, 200, after)
        self.assertIn(card["id"], after["decisions"])


if __name__ == "__main__":
    unittest.main()
