"""Crash-point enumeration: every injectable power-loss step is recoverable.

For every crash point of a multi-op transaction we:
  1. crash the writer at that point,
  2. recover on a fresh process,
  3. assert the durable state matches one of the two legal outcomes
     (fully committed, or fully absent - never half applied),
  4. assert idempotent re-recovery and monotonic revocation.
"""

from __future__ import annotations

import os

from revokecatalog.disk import CrashInjected, Disk
from revokecatalog.engine import check_access
from revokecatalog.journal import (
    CRASH_POINTS,
    load_state,
    recover,
    save_snapshot,
    submit_transaction,
)

from tests.helpers import CatalogTempCase

T1 = {
    "id": "T1",
    "ops": [
        {"op": "mkdir", "oid": "d1"},
        {"op": "link", "parent": "root", "name": "d1", "oid": "d1"},
        {"op": "mkobj", "oid": "f1", "kind": "file"},
        {"op": "link", "parent": "d1", "name": "f", "oid": "f1"},
        {"op": "replace_acl", "oid": "root",
         "grants": [{"right": "read", "subject": "alice"}]},
    ],
}

T2 = {
    "id": "T2",
    "ops": [
        {"op": "open", "hid": "H1", "path": ["d1", "f"],
         "right": "read", "subject": "alice"},
        {"op": "revoke", "aid": "A1"},
    ],
}


class CrashPointTests(CatalogTempCase):
    def test_every_crash_point_of_t1(self) -> None:
        points = self.all_crash_points(T1)
        # intent + 5 writes + commit + install + snapshot + receipt
        self.assertEqual(
            points,
            ["T1:intent"]
            + [f"T1:write:{i}" for i in range(5)]
            + ["T1:commit", "T1:install", "T1:snapshot", "T1:receipt"],
        )
        for point in points:
            with self.subTest(point=point):
                # Fully isolated disk per crash point.
                root = os.path.join(self.tmp, f"cp-{point.replace(':', '_')}")
                disk = Disk(root, crash_at=point)
                st = load_state(disk)
                crashed = False
                try:
                    submit_transaction(disk, st, T1)
                except CrashInjected:
                    crashed = True
                self.assertTrue(crashed)

                rec_disk = Disk(root)
                recovered, report = recover(rec_disk)

                if point == "T1:intent":
                    # Crash before the intent append: no journal file at all.
                    self.assertNotIn("T1", recovered.history)
                    self.assertNotIn("f1", recovered.objects)
                    self.assertEqual(report["discarded"], [])
                elif point.startswith("T1:write:"):
                    # Partial writes durable but no commit marker: discarded.
                    self.assertNotIn("T1", recovered.history)
                    self.assertNotIn("f1", recovered.objects)
                    self.assertEqual(report["discarded"], ["T1"])
                elif point in ("T1:commit", "T1:install"):
                    # Commit durable but the snapshot was not written yet:
                    # recovery replays the journal into a fresh state.
                    self.assertIn("T1", recovered.history)
                    self.assertIn("f1", recovered.objects)
                    self.assertTrue(
                        recovered.get_entry("d1", "f") is not None
                    )
                    self.assertEqual(report["replayed"], ["T1"])
                elif point == "T1:snapshot":
                    # Crash inside the atomic snapshot write: either the old
                    # snapshot (without T1) or the new one (with T1) survives,
                    # and recovery converges either way.
                    self.assertIn("T1", recovered.history)
                    self.assertIn("f1", recovered.objects)
                    self.assertTrue(
                        recovered.get_entry("d1", "f") is not None
                    )
                    self.assertEqual(
                        report["replayed"] + report["already_installed"],
                        ["T1"],
                    )
                else:
                    # Receipt loss: snapshot already contains T1, so recovery
                    # only rebuilds the missing receipt.
                    self.assertIn("T1", recovered.history)
                    self.assertIn("f1", recovered.objects)
                    self.assertTrue(
                        recovered.get_entry("d1", "f") is not None
                    )
                    self.assertEqual(report["replayed"], [])
                    self.assertEqual(report["already_installed"], ["T1"])
                    self.assertEqual(report["receipts_rebuilt"], ["T1"])

                # Repeated recovery is a no-op (idempotent).
                again, report2 = recover(Disk(root))
                self.assertEqual(again.hash(), recovered.hash())
                self.assertEqual(report2["replayed"], [])
                self.assertEqual(report2["discarded"], report["discarded"])

    def test_revocation_survives_replay_after_receipt_loss(self) -> None:
        points = self.all_crash_points(T2)
        for point in points:
            with self.subTest(point=point):
                # Isolated disk seeded with a cleanly committed T1.
                root = os.path.join(self.tmp, f"rv-{point.replace(':', '_')}")
                seed = Disk(root)
                base = load_state(seed)
                submit_transaction(seed, base, T1)

                disk = Disk(root, crash_at=point)
                st = load_state(disk)
                try:
                    submit_transaction(disk, st, T2)
                except CrashInjected:
                    pass
                recovered, _ = recover(Disk(root))

                if point in ("T2:intent", "T2:write:0", "T2:write:1"):
                    # Pre-commit: A1 still alive, no H1.
                    self.assertFalse(
                        recovered.approvals.get("A1", {}).get("revoked")
                    )
                else:
                    self.assertTrue(recovered.approvals["A1"]["revoked"])
                    self.assertIn("H1", recovered.handles)
                    h = recovered.handles["H1"]
                    self.assertTrue(h.dead)
                    self.assertEqual(h.killed_by, "A1")
                    # A later replay of the same ACL shape cannot revive H1.
                    from revokecatalog.engine import rebind_handle, CatalogError

                    with self.assertRaises(CatalogError):
                        rebind_handle(
                            recovered, "H1", ["d1", "f"], "read", "alice"
                        )
                    self.assertTrue(recovered.handles["H1"].dead)
                    # And live access through the path is still denied once the
                    # only grant has been revoked.
                    verdict = check_access(
                        recovered, ["d1", "f"], "read", "alice"
                    )
                    self.assertFalse(verdict["allow"])

    def test_staggered_publish_and_receipt(self) -> None:
        # Crash before receipt: commit already installed and visible.
        st = self.load()
        disk = Disk(self.root, crash_at="T1:receipt")
        try:
            submit_transaction(disk, st, T1)
        except CrashInjected:
            pass
        # Before recovery: no receipt file, but snapshot already durable.
        self.assertFalse(self.disk.exists("receipts/T1.json"))
        self.assertTrue(self.disk.exists("state/snapshot.json"))
        mid = self.load()
        self.assertIn("T1", mid.history)

        recovered, report = recover(Disk(self.root))
        self.assertEqual(report["receipts_rebuilt"], ["T1"])
        self.assertTrue(self.disk.exists("receipts/T1.json"))
        receipt = self.disk.read("receipts/T1.json")
        self.assertTrue(receipt["rebuilt"])
        self.assertEqual(receipt["state_hash"], recovered.hash())

    def test_retry_after_precommit_crash_is_idempotent(self) -> None:
        disk = Disk(self.root, crash_at="T1:write:2")
        st = load_state(disk)
        try:
            submit_transaction(disk, st, T1)
        except CrashInjected:
            pass
        recovered, report = recover(Disk(self.root))
        self.assertEqual(report["discarded"], ["T1"])
        # Retry the same transaction id on a clean journal; burned id forces a
        # new explicit id, and the retry installs exactly once.
        retry = dict(T1, id="T1b")
        st2 = self.load()
        receipt = self.submit_ok(st2, retry)
        self.assertEqual(receipt["txn"], "T1b")
        again, _ = recover(Disk(self.root))
        self.assertEqual(
            again.committed, ["T0", "T1b"]
        )
        self.assertIn("f1", again.objects)
