"""Regression tests for the outside review findings.

One class per review item, in review order (P0, P1, P2, P3). Each test is
written to fail on the reviewed code and pass after the fix. Everything
runs inside temporary directories, never the real home.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentdupes.config import Config  # noqa: E402
from agentdupes.propose import build_proposals  # noqa: E402
from agentdupes.scanner import Scanner  # noqa: E402
from agentdupes.server import SwipeServer  # noqa: E402
from agentdupes.types import INSPECT, SAFE, ScanSession, write_json_atomic  # noqa: E402
from tests.fixtures import make_fixture_home, make_git_repo, write  # noqa: E402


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
        # Safe file level build output in a project without git trouble.
        # A marker build folder stays a file proposal, so the builds group
        # card exists here next to the folder cards.
        write(home, "projects/myapp/package.json", b'{"name": "myapp"}\n')
        write(home, "projects/myapp/build/out.js", b"build output" * 10)
        write(home, "projects/myapp/node_modules/left-pad/index.js",
              b"module code left-pad" * 10)
        # Build output inside a dirty repository: the gate must raise it.
        # Different content, so the two do not collapse into one duplicate
        # group and the build rule really classifies both.
        make_git_repo(os.path.join(home, "projects/dirtyapp"), "dirty")
        write(home, "projects/dirtyapp/node_modules/greedy/index.js",
              b"module code greedy" * 10)
        # Age the folder directories: a fresh mtime counts as in use and
        # the gate skips in use items, folders included.
        old = time.time() - 3 * 86400
        for rel in ("projects/myapp/node_modules", "projects/myapp/node_modules/left-pad",
                    "projects/dirtyapp/node_modules", "projects/myapp/build"):
            os.utime(os.path.join(home, rel), (old, old))
        # A second single card, so a swipe can happen after confirming.
        write(home, "Downloads/setup_tool.exe", b"MZ installer stub" * 100)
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


class TestReviewP0KeyboardApprove(unittest.TestCase):
    """P0 item 2: ArrowRight must not approve Inspect items instantly.

    Every input path (button, keyboard, drag, long press) must go through
    one approve function that enforces the hold or press-again step for
    the Inspect tier. These are lint tests over app.html; the behavioral
    proof runs in a real browser session.
    """

    APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "agentdupes", "app.html")

    def setUp(self) -> None:
        with open(self.APP, encoding="utf-8") as fh:
            self.js = fh.read()

    def _function_span(self, signature: str) -> tuple[int, int]:
        start = self.js.find(signature)
        self.assertNotEqual(start, -1, f"missing in app.html: {signature}")
        depth = 0
        begun = False
        for i in range(start, len(self.js)):
            if self.js[i] == "{":
                depth += 1
                begun = True
            elif self.js[i] == "}":
                depth -= 1
                if begun and depth == 0:
                    return start, i + 1
        self.fail("unbalanced braces in app.html")

    def test_arrow_right_routes_through_request_approve(self) -> None:
        idx = self.js.find('ev.key === "ArrowRight"')
        self.assertNotEqual(idx, -1, "keyboard handler for ArrowRight missing")
        window = self.js[idx:idx + 200]
        self.assertIn("requestApprove", window,
                      "ArrowRight must go through requestApprove")
        self.assertNotIn('decide("approve")', window,
                         "ArrowRight must never call decide directly")

    def test_all_direct_approvals_live_in_one_function(self) -> None:
        start, end = self._function_span("function requestApprove")
        search_from = 0
        inside = []
        while True:
            found = self.js.find('decide("approve")', search_from)
            if found == -1:
                break
            inside.append(start <= found < end)
            search_from = found + 1
        self.assertTrue(inside, "requestApprove must exist and approve")
        self.assertTrue(all(inside),
                        "decide(\"approve\") must only be called from "
                        "requestApprove, found outside: "
                        f"{len(inside) - sum(inside)} call(s)")

    def test_long_press_release_cannot_click_next_card(self) -> None:
        # The hold timer path must mark the release so the following click
        # event is swallowed instead of landing on the next card.
        start, end = self._function_span("function requestApprove")
        hold = self.js.find('requestApprove("hold")')
        self.assertNotEqual(hold, -1,
                            "the long press timer must go through requestApprove")
        click_idx = self.js.find("btnClean.addEventListener(\"click\"")
        self.assertNotEqual(click_idx, -1)
        click_body_start, click_body_end = self._function_span_from(click_idx)
        self.assertGreaterEqual(click_body_start, hold,
                                "unexpected file layout")
        self.assertIn("justHeld", self.js[click_body_start:click_body_end],
                      "the click handler must swallow the release click "
                      "after a long press approval")

    def _function_span_from(self, callback_idx: int) -> tuple[int, int]:
        brace = self.js.find("{", callback_idx)
        depth = 0
        for i in range(brace, len(self.js)):
            if self.js[i] == "{":
                depth += 1
            elif self.js[i] == "}":
                depth -= 1
                if depth == 0:
                    return brace, i + 1
        self.fail("unbalanced braces after callback")


class TestReviewP0UnknownNotSafe(unittest.TestCase):
    """P0 item 3: Safe only when a code rule or verified duplicate proves
    it. Anything else is at least Inspect, no matter what an agent claims
    with its evidence strings."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-review3-")
        self.root = self._tmp.name
        home = os.path.join(self.root, "home")
        write(home, "Documents/thesis.tex", b"chapter one " * 50)
        write(home, "Documents/wallet.dat", b"private keys maybe " * 20)
        write(home, ".cache/pip/download/wheels-6/pkg.whl", b"wheel bytes " * 30)
        write(home, "Downloads/blob-a.bin", b"identical payload " * 20)
        write(home, "Documents/blob-b.bin", b"identical payload " * 20)
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        Config().ensure_dirs()
        self.home = home
        self.session = Scanner().scan_roots([home])
        build_proposals(self.session)

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _agent_safe(self, rel: str, category: str) -> "object":
        from agentdupes.types import Proposal

        path = os.path.join(self.home, rel)
        p = Proposal(
            id=f"agent-{rel.replace('/', '-')}", item_ids=[path], paths=[path],
            category=category, tier=SAFE,
            reason="trust me, this is disposable",
            evidence=["the agent looked at it and says it is a temp file"],
            what_breaks="nothing, trust me",
            how_to_restore="not needed, trust me",
        )
        p.source = "agent"
        return p

    def test_floor_of_unknown_extension_is_inspect(self) -> None:
        from agentdupes.policy import floor_tier

        for rel in ("Documents/thesis.tex", "Documents/wallet.dat"):
            fact = self.session.fact_for(os.path.join(self.home, rel))
            tier, why = floor_tier(fact)
            self.assertEqual(tier, INSPECT, f"{rel}: unknown content must not floor at Safe")
            self.assertTrue(why, f"{rel}: the floor must say why")

    def test_agent_cannot_call_thesis_tex_safe(self) -> None:
        from agentdupes.policy import gate_proposal

        verdict = gate_proposal(self._agent_safe("Documents/thesis.tex",
                                                 "looks-disposable"), self.session)
        self.assertEqual(verdict.verdict, "ok")
        self.assertEqual(verdict.proposal.tier, INSPECT,
                         "an evidence string is not a proof")

    def test_agent_cannot_call_wallet_dat_safe(self) -> None:
        from agentdupes.policy import gate_proposal

        verdict = gate_proposal(self._agent_safe("Documents/wallet.dat",
                                                 "looks-like-a-cache"), self.session)
        self.assertEqual(verdict.verdict, "ok")
        self.assertEqual(verdict.proposal.tier, INSPECT)

    def test_code_rule_still_proves_cache_safe(self) -> None:
        path = os.path.join(self.home, ".cache/pip/download/wheels-6/pkg.whl")
        proposal = next(p for p in self.session.proposals if p.paths == [path])
        self.assertEqual(proposal.tier, SAFE,
                         "a matching code rule is a valid proof of Safe")

    def test_verified_duplicate_still_safe(self) -> None:
        proposal = next(p for p in self.session.proposals
                        if p.category == "duplicate")
        self.assertEqual(proposal.tier, SAFE,
                         "a scanner verified duplicate is a valid proof of Safe")


class TestReviewP0CrashReconciliation(unittest.TestCase):
    """P0 item 4: killed after the move but before the manifest update,
    the entry stays planned and the reviewed restore skipped it. Restore
    and verify must reconcile planned entries against the disk, including
    the state where both links exist."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-review4-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        self.config = Config()
        self.config.ensure_dirs()
        self.home = make_fixture_home(self.root)
        from agentdupes.propose import build_proposals
        from agentdupes.types import APPROVE, Decision

        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        proposal = next(p for p in session.proposals if p.category == "installer")
        session.decisions.append(Decision(proposal_id=proposal.id,
                                          proposal_digest=proposal.digest,
                                          kind=APPROVE, timestamp=""))
        session.confirmed_at = "2026-01-01T00:00:00Z"
        from agentdupes.propose import bind_decisions

        approved, refusals = bind_decisions(session, session.decisions)
        assert not refusals, refusals
        self.approved = approved
        self.session = session

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _original_bytes(self, path: str) -> bytes:
        with open(path, "rb") as fh:
            return fh.read()

    def _crash_after_full_move(self) -> tuple:
        """Kill the executor right after the move completed and before the
        manifest update ran. Manifest says planned, disk says moved."""
        entry_path = self.approved[0].path
        original = self._original_bytes(entry_path)
        from agentdupes import executor as executor_module
        from unittest import mock

        original_move = executor_module._move_one

        def move_then_die(config, entry):
            result = original_move(config, entry)   # the move really happened
            raise KeyboardInterrupt("kill before save_batch")

        with mock.patch.object(executor_module, "_move_one", move_then_die):
            with self.assertRaises(KeyboardInterrupt):
                executor_module.quarantine_approved(self.config, self.approved)
        from agentdupes.manifest import list_batches, load_batch

        batch = load_batch(self.config, list_batches(self.config)[0])
        entry = batch.entries[0]
        self.assertEqual(entry.status, "planned")
        self.assertFalse(os.path.exists(entry.original_path),
                         "precondition: the file did move")
        self.assertTrue(os.path.exists(entry.quarantine_path),
                        "precondition: the quarantine copy exists")
        return batch, entry, original

    def test_restore_recovers_a_move_the_manifest_never_recorded(self) -> None:
        from agentdupes.executor import restore_batch

        batch, entry, original = self._crash_after_full_move()

        report = restore_batch(self.config, batch.batch_id)
        self.assertIn(entry.original_path, report.restored,
                      "a planned entry whose file moved must still restore")
        self.assertTrue(os.path.exists(entry.original_path))
        self.assertEqual(self._original_bytes(entry.original_path), original,
                         "bytes must be identical after restore")
        self.assertFalse(os.path.exists(entry.quarantine_path))

    def test_restore_resolves_both_links_without_loss(self) -> None:
        """Kill between publishing the link and unlinking the source: both
        copies exist. Restore must keep the original, clean the quarantine
        copy after verifying it, and lose nothing."""
        from agentdupes import executor as executor_module
        from agentdupes.executor import restore_batch
        from agentdupes.manifest import list_batches, load_batch
        from unittest import mock

        def link_then_die(config, entry):
            os.makedirs(os.path.dirname(entry.quarantine_path), exist_ok=True)
            os.link(entry.original_path, entry.quarantine_path)
            raise KeyboardInterrupt("kill between link and unlink")

        with mock.patch.object(executor_module, "_move_one", link_then_die):
            with self.assertRaises(KeyboardInterrupt):
                executor_module.quarantine_approved(self.config, self.approved)
        batch = load_batch(self.config, list_batches(self.config)[0])
        entry = batch.entries[0]
        self.assertEqual(entry.status, "planned")
        original = self._original_bytes(entry.original_path)

        report = restore_batch(self.config, batch.batch_id)
        self.assertTrue(os.path.exists(entry.original_path),
                        "the original must never be touched in this state")
        self.assertEqual(self._original_bytes(entry.original_path), original)
        self.assertNotIn(entry.original_path, report.conflicts)
        self.assertFalse(os.path.exists(entry.quarantine_path),
                         "the verified quarantine copy must be cleaned up")

    def test_verify_reports_interruptions_without_touching_disk(self) -> None:
        from agentdupes.executor import verify_batch
        from agentdupes.manifest import list_batches, load_batch

        batch, entry, _ = self._crash_after_full_move()
        result = verify_batch(self.config, batch.batch_id)
        states = {i["path"]: i["state"] for i in result.get("interrupted", [])}
        self.assertEqual(states.get(entry.original_path), "moved-not-recorded",
                         f"verify must name the interrupted state, got {result}")
        self.assertEqual([p for p in result["problems"] if p["why"] != "missing"], [])
        # Read only: the manifest is unchanged by verify.
        again = load_batch(self.config, batch.batch_id)
        self.assertEqual(again.entries[0].status, "planned")

    def test_verify_flags_lost_and_mismatched_planned_entries(self) -> None:
        """A planned entry whose copies both vanished is data loss and must
        be reported, and a quarantine copy that does not match the manifest
        is never silently cleaned."""
        from agentdupes import executor as executor_module
        from agentdupes.executor import verify_batch
        from agentdupes.manifest import list_batches, load_batch
        from unittest import mock

        def link_then_die(config, entry):
            os.makedirs(os.path.dirname(entry.quarantine_path), exist_ok=True)
            os.link(entry.original_path, entry.quarantine_path)
            raise KeyboardInterrupt("kill between link and unlink")

        with mock.patch.object(executor_module, "_move_one", link_then_die):
            with self.assertRaises(KeyboardInterrupt):
                executor_module.quarantine_approved(self.config, self.approved)
        batch = load_batch(self.config, list_batches(self.config)[0])
        entry = batch.entries[0]
        # Tamper with the quarantined copy: reconciliation must refuse.
        with open(entry.quarantine_path, "r+b") as fh:
            fh.write(b"TAMPERED")
        result = verify_batch(self.config, batch.batch_id)
        states = {i["path"]: i["state"] for i in result.get("interrupted", [])}
        self.assertEqual(states.get(entry.original_path), "mismatch")
        self.assertTrue(any(p["path"] == entry.original_path
                            for p in result["problems"]),
                        "a mismatched planned entry is a problem")
        self.assertTrue(os.path.exists(entry.original_path),
                        "verify must not delete the original")
        self.assertTrue(os.path.exists(entry.quarantine_path),
                        "verify must not delete the mismatched copy")
        # Now simulate total loss: both copies gone.
        os.unlink(entry.quarantine_path)
        os.unlink(entry.original_path)
        result2 = verify_batch(self.config, batch.batch_id)
        self.assertTrue(any(p["path"] == entry.original_path
                            for p in result2["problems"]),
                        "both copies missing must be reported as a problem")


class TestReviewP0LastCopyProtected(unittest.TestCase):
    """P0 item 5: deleting or changing the duplicate keeper after the scan
    must refuse the move of the other copy. The keeper digest is re-verified
    right before each move, and never every copy of a group moves."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-review5-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        self.config = Config()
        self.config.ensure_dirs()
        self.home = make_fixture_home(self.root)
        from agentdupes.propose import bind_decisions, build_proposals
        from agentdupes.types import APPROVE, Decision

        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        # The three blob copies: proposal covers two, the keeper stays.
        self.proposal = next(p for p in session.proposals
                             if p.category == "duplicate" and len(p.paths) == 2)
        session.decisions.append(Decision(proposal_id=self.proposal.id,
                                          proposal_digest=self.proposal.digest,
                                          kind=APPROVE, timestamp=""))
        session.confirmed_at = "2026-01-01T00:00:00Z"
        approved, refusals = bind_decisions(session, session.decisions)
        assert not refusals, refusals
        self.approved = approved
        self.keeper = next(a.keeper_path for a in approved if a.keeper_path)
        self.moving = [a.path for a in approved]
        self.session = session

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def test_approved_items_carry_a_verified_keeper(self) -> None:
        self.assertTrue(self.keeper, "bind must record which copy stays")
        self.assertNotIn(self.keeper, self.moving)
        self.assertTrue(os.path.exists(self.keeper))

    def test_control_keeper_intact_everything_moves(self) -> None:
        from agentdupes.executor import quarantine_approved

        report = quarantine_approved(self.config, self.approved)
        self.assertEqual(len(report.moved), 2)
        self.assertEqual(report.failed, [])

    def test_keeper_deleted_after_scan_refuses_the_move(self) -> None:
        from agentdupes.executor import quarantine_approved

        os.remove(self.keeper)
        report = quarantine_approved(self.config, self.approved)
        self.assertEqual(report.moved, [],
                         "with the keeper gone, no copy may move")
        self.assertEqual(len(report.failed), 2)
        self.assertTrue(all("keeper" in f["why"] for f in report.failed),
                        report.failed)
        for path in self.moving:
            self.assertTrue(os.path.exists(path),
                            "the remaining copy must stay in place")

    def test_keeper_content_changed_after_scan_refuses_the_move(self) -> None:
        from agentdupes.executor import quarantine_approved

        with open(self.keeper, "ab") as fh:
            fh.write(b"edited after the scan")
        report = quarantine_approved(self.config, self.approved)
        self.assertEqual(report.moved, [])
        self.assertEqual(len(report.failed), 2)

    def test_batch_never_moves_every_copy(self) -> None:
        """If the keeper itself is approved to move in the same batch, the
        duplicate move is refused: never every copy of a group."""
        from agentdupes.executor import quarantine_approved
        from agentdupes.types import ApprovedItem

        item = self.approved[0]
        keeper_also_moves = ApprovedItem(
            proposal_id="agent-keeper", path=self.keeper,
            size=item.keeper_size, mtime_ns=item.keeper_mtime_ns,
            sha256=item.keeper_sha256, category="unknown-large",
            tier="inspect",
        )
        report = quarantine_approved(self.config, [item, keeper_also_moves])
        self.assertNotIn(item.path, report.moved,
                         "the duplicate must not move when its keeper is "
                         "also approved to move")
        self.assertTrue(any("keeper" in f["why"] for f in report.failed))
        self.assertTrue(os.path.exists(item.path))


class TestReviewP0ConfirmationRequired(ServerHarness):
    """P0 item 6: quarantine ran with confirmed_at empty. The executor
    door must refuse until the review screen was confirmed, and any
    decision change after confirming invalidates the confirmation."""

    def _session(self) -> ScanSession:
        return ScanSession.load(self.session_path)

    def _swipe(self, card_id: str, digest: str = "", kind: str = "approve") -> dict:
        if not digest:
            card = next(c for c in self.state()["cards"] if c["id"] == card_id)
            digest = card["digest"]
        status, body = self.request(
            f"/api/decision?t={self.server.token}",
            {"kind": kind, "proposal_ids": [{"id": card_id, "digest": digest}]})
        assert status == 200, (status, body)
        return body

    def test_unconfirmed_decisions_never_bind(self) -> None:
        from agentdupes.propose import bind_decisions

        state = self.state()
        card = next(c for c in state["cards"] if c["kind"] == "single")
        self._swipe(card["id"], card["digest"])
        session = self._session()
        self.assertEqual(session.confirmed_at, "")
        approved, refusals = bind_decisions(session, session.decisions)
        self.assertEqual(approved, [],
                         "nothing may reach the executor without a confirmed review")
        self.assertTrue(any("confirm" in r["why"].lower() for r in refusals),
                        refusals)

    def test_confirmed_review_binds(self) -> None:
        from agentdupes.propose import bind_decisions

        state = self.state()
        card = next(c for c in state["cards"] if c["kind"] == "single")
        self._swipe(card["id"], card["digest"])
        status, body = self.request(f"/api/confirm?t={self.server.token}", {})
        self.assertEqual(status, 200)
        self.assertTrue(body["confirmed_at"])
        session = self._session()
        approved, refusals = bind_decisions(session, session.decisions)
        self.assertEqual(refusals, [])
        self.assertTrue(approved)

    def test_decision_after_confirm_invalidates_it(self) -> None:
        state = self.state()
        first = next(c for c in state["cards"] if c["kind"] == "single")
        self._swipe(first["id"], first["digest"])
        status, _ = self.request(f"/api/confirm?t={self.server.token}", {})
        session = self._session()
        self.assertTrue(session.confirmed_at)

        second = next(c for c in self.state()["cards"]
                      if c["kind"] == "single" and c["id"] not in state["decisions"]
                      and c["id"] != first["id"])
        self._swipe(second["id"], second["digest"])
        session = self._session()
        self.assertEqual(session.confirmed_at, "",
                         "a new swipe after confirming must invalidate the "
                         "confirmation, or quarantine would move unreviewed "
                         "approvals")

    def test_undo_after_confirm_invalidates_it(self) -> None:
        state = self.state()
        card = next(c for c in state["cards"] if c["kind"] == "single")
        self._swipe(card["id"], card["digest"])
        self.request(f"/api/confirm?t={self.server.token}", {})
        status, _ = self.request(f"/api/undo?t={self.server.token}", {})
        self.assertEqual(status, 200)
        session = self._session()
        self.assertEqual(session.confirmed_at, "",
                         "undoing a decision changes the plan and must "
                         "invalidate the confirmation")


class TestReviewP1AgentExplanationKept(unittest.TestCase):
    """P1 item 7: when an agent proposal overlaps a rule proposal, the
    merged card keeps the agent's reason, evidence, what breaks and how
    to restore, with the tier at the higher of the two, never below the
    floor, and the card labels it as the AI's explanation."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-review7-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        Config().ensure_dirs()
        home = os.path.join(self.root, "home")
        write(home, "Downloads/dataset_12mb.bin", os.urandom(12 * 1024 * 1024))
        # A rule Safe cache file, for the tier merge test.
        write(home, ".cache/pip/download/wheels-6/pkg.whl", b"wheel bytes" * 40)
        self.home = home
        self.session = Scanner().scan_roots([home])
        build_proposals(self.session)

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _agent_proposal(self, tier: str = "inspect") -> dict:
        path = os.path.join(self.home, "Downloads/dataset_12mb.bin")
        return {
            "id": "agent-dataset-1", "item_ids": [path], "paths": [path],
            "category": "experiment-output", "tier": tier,
            "reason": "output of the myapp training experiment from June, "
                      "the run log in the same folder names this file",
            "evidence": ["owner_app evidence: run.log names dataset_12mb.bin",
                         "the app that made it is still installed"],
            "what_breaks": "the experiment result is gone; rerunning myapp "
                           "rebuilds it in about ten minutes",
            "how_to_restore": "rerun: myapp train --resume",
            "source": "agent",
        }

    def test_merge_keeps_agent_reason_evidence_and_answers(self) -> None:
        from agentdupes.propose import merge_agent_proposals

        rule = next(p for p in self.session.proposals
                    if p.paths == [os.path.join(self.home, "Downloads/dataset_12mb.bin")])
        self.assertEqual(rule.category, "unknown-large")
        self.assertIn("no rule can explain", rule.reason,
                      "precondition: the rule card is the generic one")

        report = merge_agent_proposals(self.session, [self._agent_proposal()])
        merged = next(p for p in self.session.proposals
                      if p.paths == [os.path.join(self.home, "Downloads/dataset_12mb.bin")])
        self.assertIn("training experiment", merged.reason,
                      "the agent's reason must reach the card")
        self.assertIn("run.log", " ".join(merged.evidence),
                      "the agent's evidence must reach the card")
        self.assertIn("rerunning myapp", merged.what_breaks)
        self.assertIn("myapp train --resume", merged.how_to_restore)
        self.assertTrue(merged.agent_explained,
                        "the card must be labeled as the AI's explanation")
        self.assertTrue(any(a.get("proposal_id") == merged.id
                            for a in report["accepted"]))

    def test_merge_tier_stays_higher_of_the_two(self) -> None:
        from agentdupes.propose import merge_agent_proposals

        # The rule says Safe for the pip cache file; the agent, with the
        # same category the rule assigns, says Caution. The merge takes
        # the higher tier.
        whl = os.path.join(self.home, ".cache/pip/download/wheels-6/pkg.whl")
        proposal = next(p for p in self.session.proposals if p.paths == [whl])
        self.assertEqual(proposal.tier, "safe", "precondition")
        agent = {
            "id": "agent-cache-2", "item_ids": [whl], "paths": [whl],
            "category": "app-cache", "tier": "caution",
            "reason": "the owning app looks abandoned, I would double check",
            "evidence": ["agent read the app manifest"],
            "what_breaks": "the app rebuilds this cache on next launch",
            "how_to_restore": "no restore needed",
            "source": "agent",
        }
        merge_agent_proposals(self.session, [agent])
        merged = next(p for p in self.session.proposals if p.paths == [whl])
        self.assertEqual(merged.tier, "caution",
                         "the higher of rule Safe and agent Caution wins")
        self.assertTrue(merged.agent_explained)

    def test_merge_never_dips_below_the_floor(self) -> None:
        from agentdupes.propose import merge_agent_proposals

        # The agent claims Safe on a file no rule can explain: the floor
        # holds at Inspect no matter what the agent says.
        merge_agent_proposals(self.session, [self._agent_proposal("safe")])
        merged = next(p for p in self.session.proposals
                      if p.paths == [os.path.join(self.home, "Downloads/dataset_12mb.bin")])
        self.assertEqual(merged.tier, "inspect")

    def test_card_carries_the_ai_explanation_label(self) -> None:
        from agentdupes.propose import merge_agent_proposals
        from agentdupes.server import build_cards

        merge_agent_proposals(self.session, [self._agent_proposal()])
        path = os.path.join(self.home, "Downloads/dataset_12mb.bin")
        cards = build_cards(self.session)
        card = next(c for c in cards if any(i["path"] == path for i in c["items"]))
        self.assertTrue(card["agent_explained"],
                        "the swipe card must say the explanation is the AI's")


class TestReviewP1LargeFilesVisible(unittest.TestCase):
    """P1 item 8: files over the hash limit are not hashed, not proposed
    and not even listed. They must all be listed, hashing stays lazy
    (equal size duplicate candidates and items about to move), and an
    approved large file is hashed before it moves."""

    BIG = 200  # bytes, above the test hash limit of 64

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-review8-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        Config().ensure_dirs()
        home = os.path.join(self.root, "home")
        payload = os.urandom(self.BIG)
        write(home, "Movies/big1.bin", payload)
        write(home, "Movies/big2.bin", payload)          # same size + content
        write(home, "Movies/big3.bin", os.urandom(self.BIG - 8))  # unique size
        write(home, "Movies/big4.bin", os.urandom(self.BIG + 40))  # unique size
        write(home, "Documents/notes.txt", b"small" * 30)
        self.home = home
        self.config = Config()
        self.config.ensure_dirs()
        self.session = Scanner(max_hash_bytes=64).scan_roots([home])
        build_proposals(self.session)

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _fact(self, rel: str):
        return self.session.fact_for(os.path.join(self.home, rel))

    def test_unique_large_files_are_listed_as_cards(self) -> None:
        for rel in ("Movies/big3.bin", "Movies/big4.bin"):
            fact = self._fact(rel)
            self.assertEqual(fact.sha256, "", "precondition: not hashed")
            proposal = next((p for p in self.session.proposals
                             if p.paths == [fact.path]), None)
            self.assertIsNotNone(proposal, f"{rel} must be listed, not vanished")
            self.assertEqual(proposal.tier, INSPECT)
            self.assertTrue(any("too large" in e for e in proposal.evidence),
                            f"{rel} evidence must say it was not hashed")

    def test_equal_size_large_files_become_duplicate_candidates(self) -> None:
        f1, f2 = self._fact("Movies/big1.bin"), self._fact("Movies/big2.bin")
        self.assertTrue(f1.sha256 and f2.sha256,
                        "equal size candidates are hashed lazily")
        self.assertEqual(f1.sha256, f2.sha256)
        self.assertTrue(f1.is_duplicate and f2.is_duplicate)
        dup = next(p for p in self.session.proposals if p.category == "duplicate"
                   and {f1.path, f2.path} & set(p.paths))
        self.assertEqual(dup.tier, SAFE)
        self.assertEqual(len(dup.paths), 1,
                         "one copy moves, the keeper stays")

    def test_unique_large_file_is_never_hashed_lazily(self) -> None:
        # Only duplicate candidates of equal size are hashed: a unique
        # large file stays unhashed until it is about to move.
        self.assertEqual(self._fact("Movies/big4.bin").sha256, "")

    def test_approving_a_large_card_hashes_before_the_move(self) -> None:
        from agentdupes.executor import quarantine_approved, verify_batch
        from agentdupes.propose import bind_decisions
        from agentdupes.types import APPROVE, Decision

        path = self._fact("Movies/big3.bin").path
        proposal = next(p for p in self.session.proposals if p.paths == [path])
        self.session.decisions.append(Decision(proposal_id=proposal.id,
                                               proposal_digest=proposal.digest,
                                               kind=APPROVE, timestamp=""))
        self.session.confirmed_at = "2026-01-01T00:00:00Z"
        approved, refusals = bind_decisions(self.session, self.session.decisions)
        self.assertEqual(refusals, [])
        self.assertEqual(len(approved), 1)
        self.assertTrue(approved[0].sha256,
                        "the digest is computed when the item is about to move")
        report = quarantine_approved(self.config, approved)
        self.assertEqual(report.moved, [path])
        check = verify_batch(self.config, report.batch.batch_id)
        self.assertEqual(check["problems"], [])


class TestReviewP1DragSwipe(unittest.TestCase):
    """P1 item 9: the card supports pointer drag left, right and up,
    using the same gated approve function as every other input path."""

    APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "agentdupes", "app.html")

    def setUp(self) -> None:
        with open(self.APP, encoding="utf-8") as fh:
            self.js = fh.read()

    def _function_span(self, signature: str) -> tuple[int, int]:
        start = self.js.find(signature)
        self.assertNotEqual(start, -1, f"missing in app.html: {signature}")
        depth = 0
        begun = False
        for i in range(start, len(self.js)):
            if self.js[i] == "{":
                depth += 1
                begun = True
            elif self.js[i] == "}":
                depth -= 1
                if begun and depth == 0:
                    return start, i + 1
        self.fail("unbalanced braces in app.html")

    def test_drag_handler_exists_and_captures_the_pointer(self) -> None:
        self.assertIn("function endDrag", self.js)
        self.assertIn("setPointerCapture", self.js)
        self.assertIn("pointercancel", self.js,
                      "a cancelled drag must not decide anything")

    def test_drag_right_goes_through_request_approve(self) -> None:
        start, end = self._function_span("function endDrag")
        body = self.js[start:end]
        self.assertIn('requestApprove("drag")', body,
                      "a right drag approves through the one gated function")

    def test_drag_left_and_up_decide_keep_and_later(self) -> None:
        start, end = self._function_span("function endDrag")
        body = self.js[start:end]
        self.assertIn('decide("keep")', body, "a left drag keeps")
        self.assertIn('decide("later")', body, "an up drag decides later")

    def test_drag_below_threshold_springs_back(self) -> None:
        start, end = self._function_span("function endDrag")
        body = self.js[start:end]
        self.assertIn("DRAG_THRESHOLD", body)


class TestReviewP1UnexaminedVisible(unittest.TestCase):
    """P1 item 10: unknown small files used to vanish into one aggregate
    unexamined line once they totalled over the budget. They must be
    listed with their sizes, and the app must show what was not
    examined."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-review10-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        Config().ensure_dirs()
        home = os.path.join(self.root, "home")
        # 11 unknown 5 MB files with distinct content: 55 MB total, over
        # the 50 MB budget.
        self.paths = []
        for i in range(11):
            self.paths.append(write(home, f"Data/unknown_{i:02}.xyz",
                                    bytes([i + 1]) * (5 * 1024 * 1024)))
        self.home = home
        self.session = Scanner().scan_roots([home])
        build_proposals(self.session)

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def test_over_budget_small_files_are_listed_individually(self) -> None:
        listed = {u["path"]: u for u in self.session.unexamined if u.get("path")}
        for path in self.paths:
            self.assertIn(path, listed, f"{path} must be listed as unexamined")
            self.assertEqual(listed[path]["size"], 5 * 1024 * 1024)
            self.assertTrue(listed[path]["note"])

    def test_the_session_round_trips_the_list(self) -> None:
        self.session.save(os.path.join(self.root, "round.json"))
        loaded = ScanSession.load(os.path.join(self.root, "round.json"))
        listed = {u["path"] for u in loaded.unexamined if u.get("path")}
        for path in self.paths:
            self.assertIn(path, listed)

    def test_the_app_shows_what_was_not_examined_with_sizes(self) -> None:
        app = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "agentdupes", "app.html")
        with open(app, encoding="utf-8") as fh:
            js = fh.read()
        self.assertIn("unexamined", js,
                      "the review screen must render the unexamined list")
        self.assertIn("Not examined", js,
                      "the review screen must name the section")
        self.assertIn("u.size", js, "each entry shows its size")


class TestReviewP2MacOSPrivatePrefix(unittest.TestCase):
    """P2 item 11: on macOS the temp dirs resolve under /private, which
    the gate protects as a system prefix, so every fixture scan would
    gate reject its own proposals there. The purgeable temp areas resolve
    like their /var counterparts; system state under /private stays
    protected."""

    def test_macos_temp_areas_are_not_protected(self) -> None:
        from agentdupes.policy import protected_reason

        # macOS: /var/folders/... and /tmp resolve under /private.
        self.assertFalse(protected_reason(
            "/private/var/folders/ab/cd/T/agentdupes-eval-x/home/Downloads/setup.exe"))
        self.assertFalse(protected_reason(
            "/private/tmp/agentdupes-smoke/home/Downloads/cache/blob-a.bin"))
        self.assertFalse(protected_reason(
            "/private/var/tmp/agentdupes-smoke/home/x.bin"))

    def test_macos_system_state_under_private_stays_protected(self) -> None:
        from agentdupes.policy import protected_reason

        self.assertTrue(protected_reason("/private/var/db/launchd.db/com.apple.launchd"))
        self.assertTrue(protected_reason("/private/var/vm/swapfile0"))
        self.assertTrue(protected_reason("/private/etc/passwd"))
        self.assertTrue(protected_reason("/private/usr/bin/sqlite3"))
        self.assertTrue(protected_reason("/private/var/log/system.log"))

    def test_linux_var_split_unchanged(self) -> None:
        from agentdupes.policy import protected_reason

        self.assertFalse(protected_reason("/var/tmp/agentdupes-smoke/home/x.bin"))
        self.assertFalse(protected_reason("/var/cache/apt/archives/pkg.deb"))
        self.assertTrue(protected_reason("/var/lib/dpkg/status"))
        self.assertTrue(protected_reason("/var/log/syslog"))


class TestReviewP2MarkAtHeaderSize(unittest.TestCase):
    """P2 item 13: the header sized mark must be the cards without the
    word agent, which is unreadable at that size."""

    APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "agentdupes", "app.html")
    ASSETS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "assets")

    def test_header_mark_has_no_glyph_paths(self) -> None:
        with open(self.APP, encoding="utf-8") as fh:
            html = fh.read()
        start = html.find('<svg class="mark"')
        self.assertNotEqual(start, -1, "the app header mark is missing")
        end = html.find("</svg>", start)
        header_svg = html[start:end]
        self.assertNotIn("scale(0.02", header_svg,
                         "the word agent is unreadable at header size, "
                         "use the cards only")

    def test_cards_only_mark_asset_exists(self) -> None:
        for name in ("agent-dupes-mark-cards.svg", "agent-dupes-mark-cards-dark.svg"):
            path = os.path.join(self.ASSETS, name)
            self.assertTrue(os.path.exists(path), f"{name} missing")
            with open(path, encoding="utf-8") as fh:
                svg = fh.read()
            self.assertNotIn("scale(0.02", svg,
                             f"{name} must not carry the word agent")


class TestReviewP3OneSentence(unittest.TestCase):
    """P3 item 15: one command runs the whole flow. It asks exactly one
    question (which folders), scans, proposes, opens the swipe app in
    the browser by itself, and after the human confirms it quarantines
    and reports without another command to type."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-review15-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        Config().ensure_dirs()
        self.home = make_fixture_home(self.root)
        self.opened: list[str] = []
        self.question_answer = "1"

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _run(self) -> str:
        import io
        from unittest import mock

        import agentdupes.cli as cli

        import webbrowser

        args = argparse.Namespace(roots=[], port=0, json=False, name="run",
                                  json_sub=False)
        # Choice 3 types the paths: only the fixture home is ever scanned,
        # never the real home of whoever runs the tests.
        answers = iter(["3", self.home])

        def fake_open(url: str, *a, **kw) -> bool:
            self.opened.append(url)
            return True

        out = io.StringIO()
        with mock.patch("builtins.input", lambda *a: next(answers)), \
                mock.patch.object(webbrowser, "open", fake_open), \
                mock.patch("sys.stdout", out):
            thread = threading.Thread(target=lambda: cli.cmd_run(args))
            thread.start()
            # Wait for the server to come up, then act like the human:
            # swipe the installer card clean and confirm the review.
            self._human_swipes()
            thread.join(timeout=30)
            self.assertFalse(thread.is_alive(), "cmd_run did not finish")
        return out.getvalue()

    def _human_swipes(self) -> None:
        import json as jsonlib
        import time as timemod
        import urllib.request

        url = ""
        for _ in range(100):
            if self.opened:
                url = self.opened[0]
                break
            timemod.sleep(0.1)
        self.assertTrue(url, "the swipe app URL was never opened")
        base, token = url.split("?t=")
        with urllib.request.urlopen(base + f"api/state?t={token}") as r:
            state = jsonlib.load(r)
        card = next(c for c in state["cards"] if c["kind"] == "single"
                    and c["category"] == "installer")
        req = urllib.request.Request(
            base + f"api/decision?t={token}",
            data=jsonlib.dumps({"kind": "approve",
                                "proposal_ids": [{"id": card["id"],
                                                  "digest": card["digest"]}]}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req)
        urllib.request.urlopen(urllib.request.Request(
            base + f"api/confirm?t={token}", data=b"{}",
            headers={"Content-Type": "application/json"}, method="POST"))

    def test_run_asks_scans_opens_quarantines_and_reports(self) -> None:
        import argparse  # noqa: F401  (kept for the namespace above)

        output = self._run()
        self.assertIn("which folders", output.lower(),
                      "exactly one question about folders")
        self.assertIn("quarantined", output.lower(),
                      "the run quarantines after the human confirms")
        self.assertIn("not free", output.lower(),
                      "the report says quarantine does not free space yet")
        self.assertIn("agentdupes purge", output,
                      "the report prints the exact purge command")
        self.assertIn("agentdupes restore", output,
                      "the report prints the restore command")
        moved_file = os.path.join(self.home, "Downloads/setup_tool.exe")
        self.assertFalse(os.path.exists(moved_file),
                         "the approved installer actually moved")


class TestReviewP3FolderAsOneItem(unittest.TestCase):
    """P3 item 16: a build folder is one thing with a total size and a
    file count, not thousands of files. If anything inside needs Inspect
    the whole folder does. Every file is verified before anything moves,
    and restore brings the folder back as it was."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agentdupes-review16-")
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, "data")
        self.config = Config()
        self.config.ensure_dirs()
        home = os.path.join(self.root, "home")
        write(home, "projects/myapp/package.json", b'{"name": "myapp"}\n')
        write(home, "projects/myapp/node_modules/left-pad/index.js", b"module code" * 10)
        write(home, "projects/myapp/node_modules/left-pad/package.json", b'{"n":"lp"}')
        write(home, "projects/myapp/node_modules/deep/nested/util.js", b"util" * 30)
        write(home, "projects/myapp/__pycache__/lib.cpython-312.pyc", b"bytecode" * 20)
        make_git_repo(os.path.join(home, "projects/dirtyapp"), "dirty")
        write(home, "projects/dirtyapp/node_modules/greedy/index.js", b"module greedy" * 10)
        # Age the directories too: a fresh mtime means in use, and the
        # gate skips in use items, folders included.
        old = time.time() - 3 * 86400
        for rel in ("projects/myapp/node_modules", "projects/myapp/node_modules/left-pad",
                    "projects/myapp/node_modules/deep", "projects/myapp/node_modules/deep/nested",
                    "projects/myapp/__pycache__", "projects/dirtyapp/node_modules"):
            os.utime(os.path.join(home, rel), (old, old))
        self.home = home
        self.session = Scanner().scan_roots([home])
        build_proposals(self.session)

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _folder(self, rel: str):
        d = os.path.join(self.home, rel)
        return next((p for p in self.session.proposals if p.paths == [d]), None)

    def test_folder_proposal_covers_the_whole_tree(self) -> None:
        proposal = self._folder("projects/myapp/node_modules")
        self.assertIsNotNone(proposal, "the folder must be proposed as one item")
        self.assertEqual(proposal.tier, SAFE)
        self.assertEqual(proposal.group, "builds")
        self.assertEqual(len(proposal.item_ids), 3)
        self.assertTrue(any("3 files" in e for e in proposal.evidence))
        total = sum(self.session.facts[p].size for p in proposal.item_ids)
        self.assertTrue(any(str(total) in e for e in proposal.evidence))

    def test_no_individual_proposals_inside_the_folder(self) -> None:
        inner = os.path.join(self.home, "projects/myapp/node_modules/left-pad/index.js")
        for proposal in self.session.proposals:
            self.assertNotIn(inner, proposal.paths,
                             "files inside a proposed folder must not be "
                             "proposed again on their own")

    def test_dirty_repo_folder_raises_to_inspect(self) -> None:
        proposal = self._folder("projects/dirtyapp/node_modules")
        self.assertIsNotNone(proposal)
        self.assertEqual(proposal.tier, INSPECT,
                         "anything inside needing Inspect raises the whole folder")

    def test_card_shows_total_size_and_file_count(self) -> None:
        from agentdupes.server import build_cards

        proposal = self._folder("projects/myapp/node_modules")
        cards = build_cards(self.session)
        card = next(c for c in cards if c["id"] == proposal.id)
        self.assertEqual(card["kind"], "single")
        self.assertEqual(len(card["items"]), 1, "one folder, one card item")
        expected = sum(self.session.facts[p].size for p in proposal.item_ids)
        self.assertEqual(card["total_size"], expected)
        self.assertIn("3 files", card["items"][0]["note"])

    def test_swipe_moves_verifies_and_restores_the_folder(self) -> None:
        from agentdupes.executor import quarantine_approved, restore_batch
        from agentdupes.propose import bind_decisions
        from agentdupes.types import APPROVE, Decision

        proposal = self._folder("projects/myapp/node_modules")
        contents = {p: open(p, "rb").read() for p in proposal.item_ids}
        self.session.decisions.append(Decision(proposal_id=proposal.id,
                                               proposal_digest=proposal.digest,
                                               kind=APPROVE, timestamp=""))
        self.session.confirmed_at = "2026-01-01T00:00:00Z"
        approved, refusals = bind_decisions(self.session, self.session.decisions)
        self.assertEqual(refusals, [])
        self.assertEqual(len(approved), 3, "one ApprovedItem per file")
        self.assertTrue(all(a.folder_root == proposal.paths[0] for a in approved))

        report = quarantine_approved(self.config, approved)
        self.assertEqual(len(report.moved), 3)
        self.assertEqual(report.failed, [])
        self.assertFalse(os.path.exists(proposal.paths[0]),
                         "the emptied folder tree is pruned after the move")

        restore = restore_batch(self.config, report.batch.batch_id)
        self.assertEqual(len(restore.restored), 3)
        self.assertTrue(os.path.isdir(proposal.paths[0]),
                        "the folder comes back")
        for path, data in contents.items():
            self.assertTrue(os.path.exists(path), path)
            self.assertEqual(open(path, "rb").read(), data,
                             "every file byte identical after restore")

    def test_changed_file_blocks_the_whole_folder(self) -> None:
        from agentdupes.executor import quarantine_approved
        from agentdupes.propose import bind_decisions
        from agentdupes.types import APPROVE, Decision

        proposal = self._folder("projects/myapp/node_modules")
        self.session.decisions.append(Decision(proposal_id=proposal.id,
                                               proposal_digest=proposal.digest,
                                               kind=APPROVE, timestamp=""))
        self.session.confirmed_at = "2026-01-01T00:00:00Z"
        approved, _ = bind_decisions(self.session, self.session.decisions)
        # Change one file inside the folder after the decisions.
        victim = approved[0]
        with open(victim.path, "ab") as fh:
            fh.write(b"changed after the scan")

        report = quarantine_approved(self.config, approved)
        self.assertEqual(report.moved, [],
                         "one changed file must block the whole folder")
        self.assertEqual(len(report.failed), 3)
        for path in proposal.item_ids:
            self.assertTrue(os.path.exists(path), path)

    def test_too_large_file_inside_folder_is_included_and_shown(self) -> None:
        """A file over the hash limit inside a build folder must not
        vanish: it travels with the folder, the folder is shown at
        Inspect because nothing proves the unhashed file regenerates,
        bind hashes it before the move, and the folder restores."""
        from agentdupes.executor import quarantine_approved, restore_batch
        from agentdupes.propose import bind_decisions
        from agentdupes.types import APPROVE, Decision

        write(self.home, "projects/myapp/node_modules/huge.blob", os.urandom(100))
        old = time.time() - 3 * 86400
        os.utime(os.path.join(self.home, "projects/myapp/node_modules"), (old, old))
        os.utime(os.path.join(self.home, "projects/myapp/node_modules/huge.blob"),
                 (old, old))
        session = Scanner(max_hash_bytes=64).scan_roots([self.home])
        build_proposals(session)
        d = os.path.join(self.home, "projects/myapp/node_modules")
        proposal = next(p for p in session.proposals if p.paths == [d])
        self.assertIn(os.path.join(d, "huge.blob"), proposal.item_ids,
                      "the too large member is listed with the folder")
        self.assertEqual(proposal.tier, INSPECT,
                         "an unhashed member cannot be proven, so the "
                         "whole folder is shown at Inspect")

        contents = {p: open(p, "rb").read() for p in proposal.item_ids}
        session.decisions.append(Decision(proposal_id=proposal.id,
                                          proposal_digest=proposal.digest,
                                          kind=APPROVE, timestamp=""))
        session.confirmed_at = "2026-01-01T00:00:00Z"
        approved, refusals = bind_decisions(session, session.decisions)
        self.assertEqual(refusals, [])
        self.assertTrue(all(a.sha256 for a in approved),
                        "bind hashed every member, the big one included")

        report = quarantine_approved(self.config, approved)
        self.assertEqual(len(report.moved), len(proposal.item_ids))
        self.assertFalse(os.path.exists(d), "folder pruned after the move")
        restore = restore_batch(self.config, report.batch.batch_id)
        self.assertEqual(len(restore.restored), len(proposal.item_ids))
        for path, data in contents.items():
            self.assertEqual(open(path, "rb").read(), data,
                             "every member byte identical after restore")



class TestReviewFinalPassWindowsGitPath(unittest.TestCase):
    """propose.py must detect .git path components on Windows paths too."""

    def test_windows_backslash_git_path_is_never_proposed(self) -> None:
        from agentdupes.propose import build_proposals
        from agentdupes.types import FileFact, ScanSession

        session = ScanSession(created_at="2026-01-01T00:00:00Z", roots=["C:\\work"])
        # Duplicate pair where one copy lives inside .git using backslashes,
        # plus a large file inside .git using backslashes.
        git_obj = "C:\\work\\repo\\.git\\objects\\pack\\big.pack"
        git_dup = "C:\\work\\repo\\.git\\hooks\\dup.bin"
        normal_dup = "C:\\work\\repo\\dup.bin"
        for p, size, dup in (
            (git_obj, 20 * 1024 * 1024, False),
            (git_dup, 2 * 1024 * 1024, True),
            (normal_dup, 2 * 1024 * 1024, True),
        ):
            session.facts[p] = FileFact(
                path=p, size=size, allocated_size=size, mtime_ns=100,
                sha256="b" * 64 if dup else "a" * 64,
                kind="file", link_target="", link_resolved="", owner_app="",
                git_state="", cloud_synced=False, in_use=False, file_type="",
                is_duplicate=dup, duplicate_group=("b" * 64 if dup else ""),
            )
        proposals = build_proposals(session)
        proposed_paths = [p for prop in proposals for p in prop.paths + prop.item_ids]
        self.assertNotIn(git_obj, proposed_paths)
        self.assertNotIn(git_dup, proposed_paths)


class TestReviewFinalPassFolderSafety(unittest.TestCase):
    """Folder name alone must never make content Safe."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, ".agentdupes")
        self.home = os.path.join(self.root, "home")

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _age_dirs(self, *rels: str) -> None:
        old = time.time() - 3 * 86400
        for rel in rels:
            os.utime(os.path.join(self.home, rel), (old, old))

    def _proposal_for(self, session, rel: str):
        d = os.path.join(self.home, rel)
        return next((p for p in session.proposals if p.paths == [d]), None)

    def test_node_modules_with_wallet_and_no_package_json_is_inspect(self) -> None:
        write(self.home, "y/node_modules/wallet.dat", b"wallet-secret" * 10)
        self._age_dirs("y/node_modules")
        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        proposal = self._proposal_for(session, "y/node_modules")
        self.assertIsNotNone(proposal)
        self.assertEqual(proposal.tier, INSPECT)

    def test_orphan_build_folder_without_project_marker_is_inspect(self) -> None:
        write(self.home, "orphan/node_modules/pkg/index.js", b"module" * 10)
        self._age_dirs("orphan/node_modules", "orphan/node_modules/pkg")
        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        proposal = self._proposal_for(session, "orphan/node_modules")
        self.assertIsNotNone(proposal)
        self.assertEqual(proposal.tier, INSPECT)

    def test_marked_build_folder_with_wallet_key_or_floor_file_is_inspect(self) -> None:
        write(self.home, "app1/package.json", b'{"name":"a1"}')
        write(self.home, "app1/node_modules/wallet.dat", b"wallet" * 10)
        write(self.home, "app2/package.json", b'{"name":"a2"}')
        write(self.home, "app2/node_modules/private.key", b"keydata" * 10)
        write(self.home, "app3/package.json", b'{"name":"a3"}')
        write(self.home, "app3/node_modules/contract.pdf", b"%PDF-1.4\n" * 10)
        self._age_dirs("app1/node_modules", "app2/node_modules", "app3/node_modules")
        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        for rel in ("app1/node_modules", "app2/node_modules", "app3/node_modules"):
            proposal = self._proposal_for(session, rel)
            self.assertIsNotNone(proposal, rel)
            self.assertEqual(proposal.tier, INSPECT, rel)

    def test_marked_build_folder_with_protected_env_is_never_safe(self) -> None:
        write(self.home, "app4/package.json", b'{"name":"a4"}')
        write(self.home, "app4/node_modules/index.js", b"js" * 10)
        write(self.home, "app4/node_modules/.env", b"SECRET=1\n")
        self._age_dirs("app4/node_modules")
        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        proposal = self._proposal_for(session, "app4/node_modules")
        # Protected credential inside the folder must block it completely
        # (rejected by gate as protected, never proposed Safe).
        self.assertIsNone(proposal)


class TestReviewFinalPassExactFolderMove(unittest.TestCase):
    """Whole-directory atomic move and exact restore for build folders."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, ".agentdupes")
        self.config = Config()
        self.config.ensure_dirs()
        self.home = os.path.join(self.root, "home")
        write(self.home, "app/package.json", b'{"name":"app"}\n')
        write(self.home, "app/node_modules/pkg/index.js", b"module code" * 10)
        write(self.home, "app/node_modules/pkg/helper.js", b"helper code" * 10)
        self.empty_sub = os.path.join(self.home, "app/node_modules/empty_sub/nested_empty")
        os.makedirs(self.empty_sub, exist_ok=True)
        self.link_path = os.path.join(self.home, "app/node_modules/.bin/tool")
        os.makedirs(os.path.dirname(self.link_path), exist_ok=True)
        os.symlink("../pkg/index.js", self.link_path)
        self.perm_dir = os.path.join(self.home, "app/node_modules/pkg")
        self.perm_file = os.path.join(self.home, "app/node_modules/pkg/index.js")
        os.chmod(self.perm_file, 0o640)
        os.chmod(self.perm_dir, 0o750)
        self._age_tree(os.path.join(self.home, "app/node_modules"))

    def tearDown(self) -> None:
        try:
            os.chmod(self.perm_dir, 0o755)
        except OSError:
            pass
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _age_tree(self, top: str) -> None:
        old = time.time() - 3 * 86400
        for cur, dirs, _files in os.walk(top, followlinks=False):
            os.utime(cur, (old, old))

    def _approve_folder(self):
        from agentdupes.propose import bind_decisions
        from agentdupes.types import APPROVE, Decision

        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        d = os.path.join(self.home, "app/node_modules")
        proposal = next(p for p in session.proposals if p.paths == [d])
        session.decisions.append(Decision(proposal_id=proposal.id,
                                          proposal_digest=proposal.digest,
                                          kind=APPROVE, timestamp=""))
        session.confirmed_at = "2026-01-01T00:00:00Z"
        approved, refusals = bind_decisions(session, session.decisions)
        self.assertEqual(refusals, [])
        return d, approved

    def test_exact_move_and_restore_preserves_empty_dirs_symlinks_and_perms(self) -> None:
        from agentdupes.executor import quarantine_approved, restore_batch, verify_batch

        d, approved = self._approve_folder()
        report = quarantine_approved(self.config, approved)
        self.assertEqual(report.failed, [])
        self.assertEqual(len(report.moved), len(approved))
        self.assertFalse(os.path.exists(d),
                         "entire folder including symlinks and empty dirs must move")
        self.assertFalse(os.path.lexists(self.link_path),
                         "symlink must not stay behind after quarantine")

        v = verify_batch(self.config, report.batch.batch_id)
        self.assertEqual(v["problems"], [])

        restored = restore_batch(self.config, report.batch.batch_id)
        self.assertEqual(restored.failed, [])
        self.assertEqual(len(restored.restored), len(approved))
        self.assertTrue(os.path.isdir(self.empty_sub),
                        "empty subfolder must come back on restore")
        self.assertTrue(os.path.islink(self.link_path),
                        "symlink must come back as a symlink")
        self.assertEqual(os.readlink(self.link_path), "../pkg/index.js")
        if os.name == "posix":
            self.assertEqual(os.stat(self.perm_file).st_mode & 0o777, 0o640)
            self.assertEqual(os.stat(self.perm_dir).st_mode & 0o777, 0o750)

    def test_new_entry_after_scan_blocks_folder_move(self) -> None:
        from agentdupes.executor import quarantine_approved

        d, approved = self._approve_folder()
        sneak = os.path.join(d, "brand_new.txt")
        with open(sneak, "wb") as fh:
            fh.write(b"appeared after scan")
        report = quarantine_approved(self.config, approved)
        self.assertEqual(report.moved, [])
        self.assertEqual(len(report.failed), len(approved))
        self.assertTrue(os.path.exists(sneak))

    def test_removed_entry_after_scan_blocks_folder_move(self) -> None:
        from agentdupes.executor import quarantine_approved

        d, approved = self._approve_folder()
        os.rmdir(self.empty_sub)
        report = quarantine_approved(self.config, approved)
        self.assertEqual(report.moved, [])
        self.assertEqual(len(report.failed), len(approved))
        self.assertTrue(os.path.isdir(d))

    def test_cross_filesystem_exdev_refuses_safely(self) -> None:
        import errno
        from unittest import mock
        from agentdupes.executor import quarantine_approved

        d, approved = self._approve_folder()
        real_rename = os.rename

        def fake_rename(src, dst):
            if src == d:
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            return real_rename(src, dst)

        with mock.patch("os.rename", side_effect=fake_rename):
            report = quarantine_approved(self.config, approved)
        self.assertEqual(report.moved, [])
        self.assertEqual(len(report.failed), len(approved))
        self.assertTrue(os.path.isdir(d))
        self.assertTrue(os.path.islink(self.link_path))


class TestReviewFinalPassFolderAllOrNothing(unittest.TestCase):
    """Folder quarantine must be all or nothing, including after crashes."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, ".agentdupes")
        self.config = Config()
        self.config.ensure_dirs()
        self.home = os.path.join(self.root, "home")
        write(self.home, "app/package.json", b'{"name":"app"}\n')
        for i in range(1, 6):
            write(self.home, f"app/node_modules/pkg/f{i}.js", f"file-{i}-data".encode() * 10)
        self.empty_sub = os.path.join(self.home, "app/node_modules/empty_dir")
        os.makedirs(self.empty_sub, exist_ok=True)
        old = time.time() - 3 * 86400
        for cur, _dirs, _files in os.walk(os.path.join(self.home, "app/node_modules")):
            os.utime(cur, (old, old))

    def tearDown(self) -> None:
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _approve_five(self):
        from agentdupes.propose import bind_decisions
        from agentdupes.types import APPROVE, Decision

        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        d = os.path.join(self.home, "app/node_modules")
        proposal = next(p for p in session.proposals if p.paths == [d])
        session.decisions.append(Decision(proposal_id=proposal.id,
                                          proposal_digest=proposal.digest,
                                          kind=APPROVE, timestamp=""))
        session.confirmed_at = "2026-01-01T00:00:00Z"
        approved, refusals = bind_decisions(session, session.decisions)
        self.assertEqual(refusals, [])
        self.assertEqual(len(approved), 5)
        return d, approved

    def test_third_of_five_files_failing_moves_none(self) -> None:
        from agentdupes.executor import quarantine_approved

        d, approved = self._approve_five()
        # Mutate the 3rd of 5 files right before execution.
        with open(approved[2].path, "ab") as fh:
            fh.write(b"modified")
        report = quarantine_approved(self.config, approved)
        self.assertEqual(report.moved, [])
        self.assertEqual(len(report.failed), 5)
        for item in approved:
            self.assertTrue(os.path.exists(item.path), item.path)

    def test_save_batch_failure_after_rename_rolls_folder_back(self) -> None:
        from unittest import mock
        from agentdupes import executor as ex

        d, approved = self._approve_five()
        real_save = ex.save_batch
        calls = {"n": 0}

        def flaky_save(cfg, batch):
            calls["n"] += 1
            if calls["n"] >= 1:
                raise OSError("simulated disk full writing manifest")
            return real_save(cfg, batch)

        with mock.patch.object(ex, "save_batch", side_effect=flaky_save):
            report = ex.quarantine_approved(self.config, approved)

        self.assertEqual(report.moved, [])
        self.assertEqual(len(report.failed), 5)
        self.assertTrue(os.path.isdir(d), "folder must be rolled back on manifest save failure")
        self.assertTrue(os.path.isdir(self.empty_sub))
        for item in approved:
            self.assertTrue(os.path.exists(item.path), item.path)

    def test_crash_after_atomic_rename_reconciles_in_verify_and_restore(self) -> None:
        from agentdupes.executor import restore_batch, verify_batch
        from agentdupes.manifest import fresh_batch

        d, approved = self._approve_five()
        batch = fresh_batch(self.config, approved)
        fqroot = batch.entries[0].folder_quarantine_root
        # Simulate crash right after os.rename(d, fqroot) before manifest update.
        os.rename(d, fqroot)

        v = verify_batch(self.config, batch.batch_id)
        self.assertEqual(v["problems"], [])
        self.assertEqual(len(v["interrupted"]), 5)
        self.assertTrue(all(i["state"] == "moved-not-recorded" for i in v["interrupted"]))

        restored = restore_batch(self.config, batch.batch_id)
        self.assertEqual(restored.failed, [])
        self.assertEqual(len(restored.restored), 5)
        self.assertTrue(os.path.isdir(d))
        self.assertTrue(os.path.isdir(self.empty_sub))
        self.assertFalse(os.path.exists(fqroot))

    def test_partial_folder_batch_flagged_by_verify_and_restored(self) -> None:
        from agentdupes.executor import restore_batch, verify_batch
        from agentdupes.manifest import fresh_batch, save_batch

        d, approved = self._approve_five()
        batch = fresh_batch(self.config, approved)
        # Simulate a legacy/crashed partial move: 2 of 5 files moved individually,
        # 3 left behind as failed.
        for e in batch.entries:
            e.folder_quarantine_root = ""
        for e in batch.entries[:2]:
            os.makedirs(os.path.dirname(e.quarantine_path), exist_ok=True)
            os.rename(e.original_path, e.quarantine_path)
            e.status = "moved"
        for e in batch.entries[2:]:
            e.status = "failed"
            e.error = "simulated mid-folder failure"
        save_batch(self.config, batch)

        v = verify_batch(self.config, batch.batch_id)
        self.assertTrue(
            any("partial" in p.get("why", "").lower() for p in v["problems"]),
            f"verify_batch must flag a partially moved folder, got: {v}",
        )

        restored = restore_batch(self.config, batch.batch_id)
        self.assertEqual(restored.failed, [])
        self.assertEqual(len(restored.restored), 2)
        for item in approved:
            self.assertTrue(os.path.exists(item.path), item.path)


class TestReviewFinalPassUIAndFinish(unittest.TestCase):
    """UI server endpoints, no raw byte counts, plain labels, finish & restore."""

    def setUp(self) -> None:
        from http.server import ThreadingHTTPServer
        from agentdupes.server import Handler, SwipeServer

        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        os.environ["AGENTDUPES_HOME"] = os.path.join(self.root, ".agentdupes")
        self.config = Config()
        self.config.ensure_dirs()
        self.home = os.path.join(self.root, "home")
        write(self.home, "projects/myapp/package.json", b'{"name":"myapp"}\n')
        write(self.home, "projects/myapp/node_modules/pkg/index.js", b"code" * 40)
        write(self.home, "Downloads/setup.exe", b"MZ" + b"x" * 600)
        old = time.time() - 3 * 86400
        for rel in ("projects/myapp/node_modules", "projects/myapp/node_modules/pkg"):
            os.utime(os.path.join(self.home, rel), (old, old))
        session = Scanner().scan_roots([self.home])
        build_proposals(session)
        self.session_path = os.path.join(self.config.session_dir, "ui.json")
        session.save(self.session_path)
        self.server = SwipeServer(self.session_path)

        class Bound(ThreadingHTTPServer):
            daemon_threads = True

        self.httpd = Bound(("127.0.0.1", 0), Handler)
        Handler.app_server = self.server
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        os.environ.pop("AGENTDUPES_HOME", None)
        self._tmp.cleanup()

    def _req(self, path: str, body=None, token=None):
        import json as jsonlib
        import urllib.error
        import urllib.request

        tok = self.server.token if token is None else token
        url = f"http://127.0.0.1:{self.port}{path}"
        headers = {"X-AgentDupes-Token": tok}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = jsonlib.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers,
                                     method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, jsonlib.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, {}

    def test_no_raw_byte_counts_in_cards_or_totals(self) -> None:
        import re

        status, state = self._req("/api/state")
        self.assertEqual(status, 200)
        raw_re = re.compile(r"\b\d+\s+(?:B|bytes)\b")
        for card in state["cards"]:
            for field in ("total_size_text", "reason"):
                self.assertIsNone(raw_re.search(card[field]), f"raw bytes in {field}: {card[field]}")
            for ev in card.get("evidence", []):
                self.assertIsNone(raw_re.search(ev), f"raw bytes in evidence: {ev}")
            for item in card["items"]:
                self.assertIsNone(raw_re.search(item["size_text"]),
                                  f"raw bytes in size_text: {item['size_text']}")
        self.assertIsNone(raw_re.search(state["totals"]["move_bytes_text"]))
        self.assertIsNone(raw_re.search(state["totals"]["reclaim_text"]))

    def test_folder_approval_counts_in_move_bytes(self) -> None:
        _, state = self._req("/api/state")
        folder_card = next(c for c in state["cards"] if c["items"][0]["name"] == "node_modules")
        status, state = self._req("/api/decision", {
            "kind": "approve",
            "proposal_ids": [{"id": folder_card["id"], "digest": folder_card["digest"]}],
        })
        self.assertEqual(status, 200)
        self.assertGreater(state["totals"]["move_bytes"], 0,
                           "approved folder size must be included in move_bytes")

    def test_finish_quarantine_and_restore_via_api(self) -> None:
        _, state = self._req("/api/state")
        installer = next(c for c in state["cards"] if c["category"] == "installer")
        target = installer["items"][0]["path"]
        self._req("/api/decision", {
            "kind": "approve",
            "proposal_ids": [{"id": installer["id"], "digest": installer["digest"]}],
        })
        # Quarantine before confirm must be refused.
        st_unconfirmed, _ = self._req("/api/quarantine", {})
        self.assertEqual(st_unconfirmed, 400)

        self._req("/api/confirm", {})
        st_q, body_q = self._req("/api/quarantine", {})
        self.assertEqual(st_q, 200)
        q = body_q.get("quarantine")
        self.assertIsNotNone(q)
        self.assertEqual(q["moved_count"], 1)
        self.assertTrue(q["batch_id"])
        self.assertEqual(q["purge_command"], f"agentdupes purge {q['batch_id']}")
        self.assertFalse(os.path.exists(target))

        # Restore with wrong token must be rejected.
        st_bad, _ = self._req("/api/restore", {"batch_id": q["batch_id"]}, token="wrong")
        self.assertEqual(st_bad, 403)
        self.assertFalse(os.path.exists(target))

        # Restore with valid session token restores the file safely.
        st_r, body_r = self._req("/api/restore", {"batch_id": q["batch_id"]})
        self.assertEqual(st_r, 200)
        r = body_r.get("restore")
        self.assertIsNotNone(r)
        self.assertEqual(r["restored_count"], 1)
        self.assertTrue(os.path.exists(target))

    def test_app_html_has_plain_copy_and_no_raw_bytes_unit(self) -> None:
        from agentdupes.server import APP_HTML

        self.assertNotIn('["B", "KB"', APP_HTML)
        self.assertNotIn(' + " group, "', APP_HTML)
        self.assertIn("/api/quarantine", APP_HTML)
        self.assertIn("/api/restore", APP_HTML)

if __name__ == "__main__":
    unittest.main()
