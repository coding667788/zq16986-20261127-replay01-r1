"""Handle lifecycle: generation binding, aliases, revocation and rebinding."""

from __future__ import annotations

from revokecatalog.engine import (
    CatalogError,
    apply_transaction,
    check_access,
    open_handle,
    rebind_handle,
)
from revokecatalog.model import CatalogState


def _build_alias_world() -> CatalogState:
    st = CatalogState()
    apply_transaction(st, {
        "id": "T1",
        "ops": [
            {"op": "mkdir", "oid": "a"},
            {"op": "mkdir", "oid": "b"},
            {"op": "mkobj", "oid": "f", "kind": "file"},
            {"op": "link", "parent": "root", "name": "a", "oid": "a"},
            {"op": "link", "parent": "root", "name": "b", "oid": "b"},
            # Same object f mounted under two parents.
            {"op": "link", "parent": "a", "name": "x", "oid": "f"},
            {"op": "link", "parent": "b", "name": "y", "oid": "f"},
            {"op": "replace_acl", "oid": "root",
             "grants": [{"right": "read", "subject": "u"}]},
        ],
    }, "T1")
    return st


import unittest


class AliasAndHandleTests(unittest.TestCase):
    def test_two_alias_paths_reach_same_object(self) -> None:
        st = _build_alias_world()
        e1 = st.resolve_path(["a", "x"])
        e2 = st.resolve_path(["b", "y"])
        self.assertIsNotNone(e1)
        self.assertEqual(e1["oid"], e2["oid"])

        h1 = open_handle(st, ["a", "x"], "read", "u", hid="H1", txn="T2")
        h2 = open_handle(st, ["b", "y"], "read", "u", hid="H2", txn="T2")
        self.assertEqual(h1.oid, h2.oid)
        self.assertNotEqual(h1.bound_gens, h2.bound_gens)

    def test_shared_ancestor_change_kills_both_aliases(self) -> None:
        st = _build_alias_world()
        open_handle(st, ["a", "x"], "read", "u", hid="H1")
        open_handle(st, ["b", "y"], "read", "u", hid="H2")
        # Revoke the shared root grant A1: every dependent handle dies.
        apply_transaction(st, {"id": "T3", "ops": [{"op": "revoke", "aid": "A1"}]}, "T3")
        for hid in ("H1", "H2"):
            self.assertTrue(st.handles[hid].dead)
            self.assertEqual(st.handles[hid].killed_by, "A1")

    def test_restore_same_path_and_acl_cannot_revive_revoked_handle(self) -> None:
        st = _build_alias_world()
        h = open_handle(st, ["a", "x"], "read", "u", hid="H1")
        self.assertEqual(h.approval_ids, ["A1"])
        apply_transaction(st, {"id": "T3", "ops": [{"op": "revoke", "aid": "A1"}]}, "T3")
        # Recreate an identical-looking grant (new approval id A2).
        apply_transaction(st, {
            "id": "T4",
            "ops": [{"op": "replace_acl", "oid": "root",
                     "grants": [{"right": "read", "subject": "u"}]}],
        }, "T4")
        # Fresh open works; the old handle stays permanently dead.
        open_handle(st, ["a", "x"], "read", "u", hid="H3")
        with self.assertRaises(CatalogError):
            rebind_handle(st, "H1", ["a", "x"], "read", "u")
        self.assertTrue(st.handles["H1"].dead)
        self.assertFalse(st.handles["H3"].dead)

    def test_superseded_grant_allows_explicit_rebind(self) -> None:
        st = _build_alias_world()
        open_handle(st, ["a", "x"], "read", "u", hid="H1")
        # Replace (not revoke) the root grant: H1 goes stale but is salvageable.
        apply_transaction(st, {
            "id": "T3",
            "ops": [{"op": "replace_acl", "oid": "root",
                     "grants": [{"right": "read", "subject": "u"}]}],
        }, "T3")
        self.assertTrue(st.handles["H1"].stale)
        self.assertEqual(st.handles["H1"].stale_reason, "approval_superseded")
        verdict = check_access(st, ["a", "x"], "read", "u", hid="H1")
        self.assertFalse(verdict["allow"])
        # Explicit path replacement + re-verification rebuilds generations.
        rebind_handle(st, "H1", ["a", "x"], "read", "u")
        self.assertFalse(st.handles["H1"].dead)
        self.assertFalse(st.handles["H1"].stale)
        self.assertEqual(st.handles["H1"].approval_ids, ["A2"])
        verdict = check_access(st, ["a", "x"], "read", "u", hid="H1")
        self.assertTrue(verdict["allow"])

    def test_rename_invalidates_generation_and_rebind_rebuilds(self) -> None:
        st = _build_alias_world()
        open_handle(st, ["a", "x"], "read", "u", hid="H1")
        apply_transaction(st, {
            "id": "T3",
            "ops": [{"op": "move", "src_parent": "a", "src_name": "x",
                     "dst_parent": "a", "dst_name": "x2"}],
        }, "T3")
        # Old path gone, old handle stale through the removed entry key.
        self.assertIsNone(st.resolve_path(["a", "x"]))
        self.assertTrue(st.handles["H1"].stale)
        self.assertFalse(st.handles["H1"].dead)
        # New path keeps the same object id.
        e = st.resolve_path(["a", "x2"])
        self.assertEqual(e["oid"], "f")
        # The old handle is stale but salvageable via an explicit rebind.
        self.assertTrue(st.handles["H1"].stale)
        from revokecatalog.engine import rebind_handle

        rebind_handle(st, "H1", ["a", "x2"], "read", "u")
        self.assertFalse(st.handles["H1"].stale)
        verdict = check_access(st, ["a", "x2"], "read", "u", hid="H1")
        self.assertTrue(verdict["allow"])

    def test_open_denied_without_grant(self) -> None:
        st = _build_alias_world()
        with self.assertRaises(CatalogError):
            open_handle(st, ["a", "x"], "write", "u")

    def test_parent_chain_is_audited(self) -> None:
        st = _build_alias_world()
        # Grant only on directory a; an inherited grant must reach f.
        apply_transaction(st, {
            "id": "T2",
            "ops": [{"op": "replace_acl", "oid": "a",
                     "grants": [{"right": "write", "subject": "w"}]}],
        }, "T2")
        verdict = check_access(st, ["a", "x"], "write", "w")
        self.assertTrue(verdict["allow"])
        self.assertIn("A2", verdict["approval_ids"])
        # The sibling alias through b does not inherit a's grant.
        verdict2 = check_access(st, ["b", "y"], "write", "w")
        self.assertFalse(verdict2["allow"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
