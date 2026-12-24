"""Unit tests for the policy gate, floors and protected paths."""

from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentdupes.policy import floor_tier, protected_reason  # noqa: E402
from agentdupes.types import FileFact  # noqa: E402


def fact(path: str, kind: str = "file", **kw) -> FileFact:
    base = dict(
        path=path, size=10, allocated_size=10, mtime_ns=123, sha256="a" * 64,
        kind=kind, link_target="", link_resolved="", owner_app="", git_state="",
        cloud_synced=False, in_use=False, file_type="", note="",
    )
    base.update(kw)
    return FileFact(**base)


class ProtectedPaths(unittest.TestCase):
    def test_component_check_after_resolve(self) -> None:
        # A directory junction style path that resolves into .ssh.
        self.assertTrue(protected_reason("/tmp/alias/../home/u/.ssh/id_ed25519"))
        self.assertTrue(protected_reason("/home/u/.ssh/id_rsa"))
        self.assertTrue(protected_reason("/home/u/.gnupg/secring.gpg"))
        self.assertTrue(protected_reason("/home/u/Backups/vault.kdbx"))
        self.assertTrue(protected_reason("/home/u/projects/api/.env"))
        self.assertTrue(protected_reason("/home/u/projects/api/.env.local"))
        self.assertTrue(protected_reason("/home/u/Library/Keychains/login.keychain-db"))

    def test_system_directories(self) -> None:
        for p in ("/usr/lib/lib.so", "/etc/passwd", "/bin/ls", "/opt/tool/x",
                  "/var/lib/dpkg/status", "/var/log/syslog"):
            self.assertTrue(protected_reason(p), p)
        # /var/cache is a designed-to-be-purgeable cache.
        self.assertFalse(protected_reason("/var/cache/apt/archives/pkg.deb"))

    def test_mac_and_windows_program_dirs(self) -> None:
        self.assertTrue(protected_reason("/System/Library/CoreServices/x"))
        self.assertTrue(protected_reason("/Applications/Tool.app/Contents/x"))
        self.assertTrue(protected_reason("C:/Windows/System32/cmd.exe"))
        self.assertTrue(protected_reason("C:/Program Files/App/x.exe"))

    def test_agentdupes_own_data(self) -> None:
        self.assertTrue(protected_reason("/home/u/.agentdupes/quarantine/x.bin"))
        self.assertTrue(protected_reason("/home/u/.agentdupes/sessions/scan.json"))

    def test_browser_profiles_protected_caches_not(self) -> None:
        self.assertTrue(protected_reason(
            "/home/u/.config/google-chrome/Default/Bookmarks"))
        self.assertTrue(protected_reason(
            "/home/u/.config/google-chrome/Default/Cookies"))
        # Cache folders inside a profile stay cleanable.
        self.assertFalse(protected_reason(
            "/home/u/.config/google-chrome/Default/Cache/f_000001"))
        self.assertFalse(protected_reason(
            "/home/u/.cache/mozilla/firefox/x.default/cache2/ENTRY"))

    def test_normal_files_not_protected(self) -> None:
        self.assertFalse(protected_reason("/home/u/Downloads/setup.exe"))
        self.assertFalse(protected_reason("/home/u/.cache/pip/x.whl"))
        self.assertFalse(protected_reason("/home/u/Documents/report.pdf"))


class Floors(unittest.TestCase):
    def test_personal_content_floors(self) -> None:
        cases = {
            "report.pdf": "document",
            "notes.txt": "document",
            "photo.png": "photo",
            "clip.mp4": "video",
            "song.mp3": "audio",
            "data.sqlite": "database",
            "machine.vmdk": "disk-image",
            "backup.iso": "disk-image",
        }
        for name, expect in cases.items():
            f = fact(f"/home/u/Mixed/{name}")
            tier, why = floor_tier(f)
            self.assertEqual(tier, "inspect", name)
            self.assertTrue(why, name)

    def test_git_and_cloud_floors(self) -> None:
        tier, _ = floor_tier(fact("/r/f.bin", git_state="dirty"))
        self.assertEqual(tier, "inspect")
        tier, _ = floor_tier(fact("/r/f.bin", git_state="unpushed"))
        self.assertEqual(tier, "inspect")
        tier, _ = floor_tier(fact("/r/f.bin", git_state="unknown"))
        self.assertEqual(tier, "inspect")
        tier, _ = floor_tier(fact("/r/f.bin", cloud_synced=True))
        self.assertEqual(tier, "inspect")

    def test_unknown_extension_floors_inspect_not_safe(self) -> None:
        """Inverted floor (review P0-3): an unknown content type never
        floors at Safe. Safe needs a proof, which only the gate accepts
        from code: a matching rule or a verified duplicate."""
        tier, why = floor_tier(fact("/home/u/Mixed/thesis.tex"))
        self.assertEqual(tier, "inspect")
        self.assertTrue(why)
        tier, why = floor_tier(fact("/home/u/Mixed/wallet.dat"))
        self.assertEqual(tier, "inspect")
        self.assertTrue(why)

    def test_rule_matched_cache_file_gates_safe(self) -> None:
        """The gate accepts a code rule as proof: a cache file with an
        unknown extension still gates Safe under a matching rule proposal."""
        from agentdupes.policy import gate_proposal
        from agentdupes.propose import build_proposals
        from agentdupes.scanner import Scanner
        from agentdupes.types import Proposal, ScanSession

        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            os.makedirs(os.path.join(home, ".cache/pip/download"))
            path = os.path.join(home, ".cache/pip/download/wheels.whl")
            with open(path, "wb") as fh:
                fh.write(b"wheel bytes")
            old = time.time() - 3 * 86400
            os.utime(path, (old, old))  # not in use, so the gate proposes it
            session = Scanner().scan_roots([home])
            build_proposals(session)
            rule_proposal = next(p for p in session.proposals if p.paths == [path])
            self.assertEqual(rule_proposal.tier, "safe")
            # An agent claiming the same category the rule assigns gets the
            # same proof, because the gate re-runs the rule itself.
            agent = Proposal(id="agent-cache", item_ids=[path], paths=[path],
                             category=rule_proposal.category, tier="safe",
                             reason="same as the rule says",
                             evidence=["agent looked at it"],
                             what_breaks="the app rebuilds this cache",
                             how_to_restore="no restore needed")
            agent.source = "agent"
            verdict = gate_proposal(agent, session)
            self.assertEqual(verdict.verdict, "ok")
            self.assertEqual(verdict.proposal.tier, "safe")
            # An agent claiming a different category gets no proof.
            impostor = Proposal(id="agent-impostor", item_ids=[path],
                                paths=[path], category="not-a-real-rule",
                                tier="safe", reason="trust me",
                                evidence=["agent looked at it"],
                                what_breaks="nothing, trust me",
                                how_to_restore="not needed, trust me")
            impostor.source = "agent"
            verdict2 = gate_proposal(impostor, session)
            self.assertEqual(verdict2.verdict, "ok")
            self.assertEqual(verdict2.proposal.tier, "inspect")

    def test_symlinks_and_specials_floor_inspect(self) -> None:
        tier, _ = floor_tier(fact("/r/link", kind="symlink"))
        self.assertEqual(tier, "inspect")
        tier, _ = floor_tier(fact("/r/sock", kind="other"))
        self.assertEqual(tier, "inspect")

    def test_windows_drive_component_check(self) -> None:
        self.assertTrue(protected_reason("C:\\Windows\\System32\\cmd.exe"))
        self.assertTrue(protected_reason(
            "C:\\Users\\u\\AppData\\..\\..\\..\\Windows\\x"))


if __name__ == "__main__":
    unittest.main()
