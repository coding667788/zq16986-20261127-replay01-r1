"""Audit: shortest proof chains, BFS over aliases, historical txn snapshots."""

from __future__ import annotations

import os
import tempfile
import unittest

from revokecatalog.audit import proof_for_object, proof_for_path
from revokecatalog.disk import Disk
from revokecatalog.engine import apply_transaction
from revokecatalog.journal import recover, submit_transaction
from revokecatalog.model import CatalogState


class AuditLogicTests(unittest.TestCase):
    def _world(self) -> CatalogState:
        st = CatalogState()
        apply_transaction(st, {
            "id": "T1",
            "ops": [
                {"op": "mkdir", "oid": "d1"},
                {"op": "mkdir", "oid": "d2"},
                {"op": "mkobj", "oid": "f", "kind": "file"},
                {"op": "link", "parent": "root", "name": "d1", "oid": "d1"},
                {"op": "link", "parent": "root", "name": "d2", "oid": "d2"},
                # Short alias: /d2/f (length 2)
                {"op": "link", "parent": "d2", "name": "f", "oid": "f"},
                # Long alias: /d1/deep/f (length 3)
                {"op": "mkdir", "oid": "deep"},
                {"op": "link", "parent": "d1", "name": "deep", "oid": "deep"},
                {"op": "link", "parent": "deep", "name": "f", "oid": "f"},
                {"op": "replace_acl", "oid": "root",
                 "grants": [{"right": "read", "subject": "u"}]},
            ],
        }, "T1")
        return st

    def test_bfs_picks_shortest_alias_proof(self) -> None:
        st = self._world()
        proof = proof_for_object(st, "f", "read", "u")
        self.assertTrue(proof["allow"])
        self.assertEqual(proof["path"], ["d2", "f"])
        self.assertEqual(proof["length"], 2)
        self.assertEqual(proof["proof_approval"], "A1")

    def test_explicit_path_proof_records_generations(self) -> None:
        st = self._world()
        proof = proof_for_path(st, ["d1", "deep", "f"], "read", "u")
        self.assertTrue(proof["allow"])
        self.assertEqual(proof["length"], 3)
        self.assertEqual(len(proof["gens"]), 3)
        self.assertEqual(proof["oid"], "f")

    def test_unreachable_object_report(self) -> None:
        st = self._world()
        apply_transaction(st, {
            "id": "T2",
            "ops": [
                {"op": "unlink", "parent": "d2", "name": "f"},
                {"op": "unlink", "parent": "deep", "name": "f"},
            ],
        }, "T2")
        proof = proof_for_object(st, "f", "read", "u")
        self.assertFalse(proof["allow"])
        self.assertEqual(proof["reason"], "unreachable")

    def test_no_grant_report(self) -> None:
        st = self._world()
        proof = proof_for_object(st, "f", "write", "u")
        self.assertFalse(proof["allow"])
        self.assertEqual(proof["reason"], "no_grant")


class HistoricalSnapshotTests(unittest.TestCase):
    def test_audit_at_old_txn_uses_old_snapshot(self) -> None:
        tmp = tempfile.mkdtemp(prefix="revcat-audit-")
        try:
            disk = Disk(os.path.join(tmp, "d"))
            st = CatalogState()
            submit_transaction(disk, st, {
                "id": "T1",
                "ops": [
                    {"op": "mkdir", "oid": "d"},
                    {"op": "link", "parent": "root", "name": "d", "oid": "d"},
                    {"op": "mkobj", "oid": "f", "kind": "file"},
                    {"op": "link", "parent": "d", "name": "f", "oid": "f"},
                    {"op": "replace_acl", "oid": "root",
                     "grants": [{"right": "read", "subject": "u"}]},
                ],
            })
            submit_transaction(disk, st, {
                "id": "T2",
                "ops": [{"op": "revoke", "aid": "A1"}],
            })
            # Current world: revoked, denied.
            live, _ = recover(disk)
            now = proof_for_path(live, ["d", "f"], "read", "u")
            self.assertFalse(now["allow"])
            # Historical world at T1: the same request was allowed.
            from revokecatalog.cli import _state_at_txn

            old = _state_at_txn(disk, live, "T1")
            self.assertIsNotNone(old)
            then = proof_for_path(old, ["d", "f"], "read", "u")
            self.assertTrue(then["allow"])
            self.assertEqual(then["proof_approval"], "A1")
            # Live snapshot was not mutated.
            self.assertTrue(live.approvals["A1"]["revoked"])
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
