"""Edge cases: delete-and-reuse, transient unreachability, multi-op txns."""

from __future__ import annotations

import unittest

from revokecatalog.engine import (
    CatalogError,
    apply_op,
    apply_transaction,
    check_access,
    open_handle,
)
from revokecatalog.model import CatalogState


class EdgeCaseTests(unittest.TestCase):
    def test_delete_then_reuse_same_name_is_new_object(self) -> None:
        st = CatalogState()
        apply_transaction(st, {
            "id": "T1",
            "ops": [
                {"op": "mkdir", "oid": "d"},
                {"op": "link", "parent": "root", "name": "d", "oid": "d"},
                {"op": "mkobj", "oid": "old", "kind": "file"},
                {"op": "link", "parent": "d", "name": "name", "oid": "old"},
                {"op": "replace_acl", "oid": "root",
                 "grants": [{"right": "read", "subject": "u"}]},
            ],
        }, "T1")
        h = open_handle(st, ["d", "name"], "read", "u", hid="H1")
        self.assertEqual(h.oid, "old")

        apply_transaction(st, {
            "id": "T2",
            "ops": [
                {"op": "unlink", "parent": "d", "name": "name"},
                {"op": "mkobj", "oid": "new", "kind": "file"},
                {"op": "link", "parent": "d", "name": "name", "oid": "new"},
            ],
        }, "T2")

        entry = st.resolve_path(["d", "name"])
        self.assertEqual(entry["oid"], "new")
        self.assertNotEqual(entry["oid"], "old")
        # Old object still exists (stable id) but is detached and unreachable.
        self.assertIn("old", st.objects)
        self.assertNotIn("old", st.reachable_oid_set())
        # Old handle is stale (rebindable); a check against the reused name
        # detects the target identity change.
        self.assertTrue(st.handles["H1"].stale)
        verdict = check_access(st, ["d", "name"], "read", "u", hid="H1")
        self.assertFalse(verdict["allow"])
        self.assertEqual(verdict["reason"], "stale:entry_removed")

    def test_transaction_with_temporarily_unreachable_directory(self) -> None:
        st = CatalogState()
        apply_transaction(st, {
            "id": "T1",
            "ops": [
                {"op": "mkdir", "oid": "d"},
                {"op": "mkdir", "oid": "sub"},
                {"op": "mkobj", "oid": "f", "kind": "file"},
                {"op": "link", "parent": "root", "name": "d", "oid": "d"},
                {"op": "link", "parent": "d", "name": "sub", "oid": "sub"},
                {"op": "link", "parent": "sub", "name": "f", "oid": "f"},
            ],
        }, "T1")
        # Mid-transaction the subtree is detached, then reattached: the final
        # state is reachable again, and validation happens on the scratch copy.
        apply_transaction(st, {
            "id": "T2",
            "ops": [
                {"op": "unlink", "parent": "d", "name": "sub"},
                {"op": "link", "parent": "d", "name": "sub2", "oid": "sub"},
            ],
        }, "T2")
        self.assertIsNone(st.resolve_path(["d", "sub", "f"]))
        entry = st.resolve_path(["d", "sub2", "f"])
        self.assertEqual(entry["oid"], "f")
        # While detached, a direct walk correctly reports unreachable.
        scratch = st.clone()
        apply_op(scratch, {"op": "unlink", "parent": "d", "name": "sub2"}, "T3")
        verdict = check_access(scratch, ["d", "sub2", "f"], "read", "u")
        self.assertFalse(verdict["allow"])
        self.assertEqual(verdict["reason"], "unreachable")

    def test_failed_transaction_leaves_state_untouched(self) -> None:
        st = CatalogState()
        before = st.hash()
        with self.assertRaises(CatalogError):
            apply_transaction(st, {
                "id": "T1",
                "ops": [
                    {"op": "mkdir", "oid": "d"},
                    {"op": "link", "parent": "root", "name": "d", "oid": "d"},
                    {"op": "link", "parent": "root", "name": "d", "oid": "d"},
                ],
            }, "T1")
        self.assertEqual(st.hash(), before)
        self.assertNotIn("T1", st.history)

    def test_rename_and_acl_replace_in_one_transaction(self) -> None:
        st = CatalogState()
        apply_transaction(st, {
            "id": "T1",
            "ops": [
                {"op": "mkdir", "oid": "d"},
                {"op": "link", "parent": "root", "name": "d", "oid": "d"},
                {"op": "mkobj", "oid": "f", "kind": "file"},
                {"op": "link", "parent": "d", "name": "old", "oid": "f"},
                {"op": "replace_acl", "oid": "root",
                 "grants": [{"right": "read", "subject": "u"}]},
            ],
        }, "T1")
        open_handle(st, ["d", "old"], "read", "u", hid="H1")
        apply_transaction(st, {
            "id": "T2",
            "ops": [
                {"op": "move", "src_parent": "d", "src_name": "old",
                 "dst_parent": "d", "dst_name": "new"},
                {"op": "replace_acl", "oid": "root",
                 "grants": [{"right": "read", "subject": "u"},
                            {"right": "read", "subject": "v"}]},
            ],
        }, "T2")
        self.assertIsNotNone(st.resolve_path(["d", "new"]))
        self.assertIsNone(st.resolve_path(["d", "old"]))
        # Old grant superseded (A2 exists, A1 superseded); H1 stale/rebindable.
        self.assertTrue(st.approvals["A1"]["superseded_by"])
        self.assertTrue(st.handles["H1"].stale)

    def test_directory_cycle_is_rejected(self) -> None:
        st = CatalogState()
        apply_transaction(st, {
            "id": "T1",
            "ops": [
                {"op": "mkdir", "oid": "a"},
                {"op": "mkdir", "oid": "b"},
                {"op": "link", "parent": "root", "name": "a", "oid": "a"},
                {"op": "link", "parent": "a", "name": "b", "oid": "b"},
            ],
        }, "T1")
        with self.assertRaises(CatalogError):
            apply_transaction(st, {
                "id": "T2",
                "ops": [
                    {"op": "unlink", "parent": "root", "name": "a"},
                    {"op": "link", "parent": "b", "name": "a", "oid": "a"},
                ],
            }, "T2")

    def test_duplicate_txid_rejected(self) -> None:
        st = CatalogState()
        tx = {"id": "T9", "ops": [{"op": "mkdir", "oid": "x"}]}
        apply_transaction(st, tx, "T9")
        with self.assertRaises(CatalogError):
            apply_transaction(st, tx, "T9")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
