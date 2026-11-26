"""End-to-end CLI tests driven through argparse main() with JSON payloads."""

from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from revokecatalog.cli import main


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="revcat-cli-")
        self.root = os.path.join(self.tmp, "disk")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(self, name: str, payload: dict) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        return path

    def _run(self, cmd: str, payload: dict, expect_code: int = 0) -> dict:
        path = self._req(f"{cmd}-{abs(hash(json.dumps(payload, sort_keys=True)))}.json", payload)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([cmd, path])
        self.assertEqual(code, expect_code, buf.getvalue())
        return json.loads(buf.getvalue())

    def test_full_cli_lifecycle(self) -> None:
        self._run("init", {"root": self.root})

        txn = {
            "id": "T1",
            "ops": [
                {"op": "mkdir", "oid": "d"},
                {"op": "link", "parent": "root", "name": "d", "oid": "d"},
                {"op": "mkobj", "oid": "f", "kind": "file"},
                {"op": "link", "parent": "d", "name": "f", "oid": "f"},
                {"op": "replace_acl", "oid": "root",
                 "grants": [{"right": "read", "subject": "alice"}]},
            ],
        }
        receipt = self._run("submit", {"root": self.root, "transaction": txn})
        self.assertEqual(receipt["status"], "committed")

        # Crash point enumeration then an actual injected crash + recovery.
        points = self._run(
            "crashpoints", {"txn_id": "T2", "transaction": {
                "ops": [{"op": "revoke", "aid": "A1"}]}}
        )
        self.assertIn("T2:commit", points["crash_points"])

        crash = self._run(
            "submit",
            {"root": self.root, "crash_at": "T2:receipt",
             "transaction": {"id": "T2",
                             "ops": [{"op": "revoke", "aid": "A1"}]}},
            expect_code=2,
        )
        self.assertTrue(crash["crash"])
        # A1 was the only read grant; its revocation survives the crash.
        rec = self._run("recover", {"root": self.root})
        self.assertIn("T2", rec["committed"])
        self.assertEqual(rec["report"]["receipts_rebuilt"], ["T2"])

        receipt2 = self._run("receipt", {"root": self.root, "txn": "T2"})
        self.assertTrue(receipt2["rebuilt"])

        # Access now denied because A1 was revoked.
        verdict = self._run(
            "access",
            {"root": self.root, "path": ["d", "f"],
             "right": "read", "subject": "alice"},
        )
        self.assertFalse(verdict["allow"])

        # Historical audit at T1 still proves the old grant.
        hist = self._run(
            "audit",
            {"root": self.root, "at_txn": "T1", "path": ["d", "f"],
             "right": "read", "subject": "alice"},
        )
        self.assertTrue(hist["allow"])
        self.assertEqual(hist["proof_approval"], "A1")

    def test_search_cli(self) -> None:
        scenario = {
            "processes": [
                {"pid": "p1", "events": [
                    {"id": "A", "ops": [
                        {"op": "mkobj", "oid": "a", "kind": "file"}]},
                ]},
                {"pid": "p2", "events": [
                    {"id": "B", "ops": [
                        {"op": "mkobj", "oid": "b", "kind": "file"}]},
                ]},
            ],
            "requests": [
                {"kind": "access", "path": [], "right": "read",
                 "subject": "u"},
            ],
        }
        out = self._run("search", scenario)
        # Both interleavings reach the same two-object structural state.
        self.assertEqual(out["total_orders_explored"], 2)
        self.assertFalse(out["schedule_dependent"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
