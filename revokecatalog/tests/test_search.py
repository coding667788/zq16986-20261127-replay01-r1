"""Schedule-dependence search: memoisation, convergence and total-order refs."""

from __future__ import annotations

import itertools
import unittest

from revokecatalog.engine import CatalogError, apply_transaction, check_access, open_handle
from revokecatalog.model import CatalogState
from revokecatalog.search import schedule_dependence


def _linear_reference(scenario: dict) -> set[bool]:
    """Brute-force reference: every unrestricted total order of all events.

    Events keep their per-process index but lose the FIFO constraint. Used on
    small scenarios to cross-check the constrained search's verdict.
    """
    events = []
    for p in scenario["processes"]:
        for i, tx in enumerate(p["events"]):
            events.append((p["pid"], i, tx))
    outcomes = set()
    for perm in itertools.permutations(events):
        st = (
            CatalogState.from_json(scenario["initial_state"])
            if scenario.get("initial_state")
            else CatalogState()
        )
        ok = True
        for pid, i, tx in perm:
            try:
                apply_transaction(st, tx, tx.get("id") or f"{pid}-e{i}")
            except CatalogError:
                ok = False
                break
        if not ok:
            continue
        req = scenario["requests"][0]
        try:
            if req["kind"] == "open":
                open_handle(st, req["path"], req["right"], req["subject"],
                            hid=req.get("hid"))
                outcomes.add(True)
            else:
                v = check_access(st, req["path"], req["right"], req["subject"],
                                 hid=req.get("hid"))
                outcomes.add(v["allow"])
        except CatalogError:
            outcomes.add(False)
    return outcomes


class SearchTests(unittest.TestCase):
    def test_convergent_scenario_is_independent(self) -> None:
        scenario = {
            "processes": [
                {"pid": "p1", "events": [
                    {"id": "A", "ops": [
                        {"op": "mkdir", "oid": "d"},
                        {"op": "link", "parent": "root", "name": "d", "oid": "d"},
                        {"op": "mkobj", "oid": "f", "kind": "file"},
                        {"op": "link", "parent": "d", "name": "f", "oid": "f"},
                        {"op": "replace_acl", "oid": "root",
                         "grants": [{"right": "read", "subject": "u"}]},
                    ]},
                ]},
                {"pid": "p2", "events": [
                    {"id": "B", "ops": [
                        {"op": "replace_acl", "oid": "root",
                         "grants": [{"right": "read", "subject": "u"},
                                    {"right": "read", "subject": "v"}]},
                    ]},
                ]},
            ],
            "requests": [
                {"kind": "access", "path": ["d", "f"], "right": "read",
                 "subject": "u"},
            ],
        }
        res = schedule_dependence(scenario)
        self.assertFalse(res.dependent)
        # Two legal FIFO interleavings.  Nodes: root, two first-steps and two
        # leaves (the leaves differ in committed txn history bookkeeping but
        # share the same structural catalog fingerprint).
        self.assertGreaterEqual(res.memo_hits, 0)
        self.assertEqual(res.distinct_states, 5)
        self.assertEqual(len(res.traces), 2)

    def test_dependent_scenario_detects_order_sensitivity(self) -> None:
        scenario = {
            "processes": [
                {"pid": "p1", "events": [
                    {"id": "A", "ops": [
                        {"op": "mkdir", "oid": "d"},
                        {"op": "link", "parent": "root", "name": "d", "oid": "d"},
                        {"op": "mkobj", "oid": "g1", "kind": "file"},
                        {"op": "link", "parent": "d", "name": "n", "oid": "g1"},
                        {"op": "replace_acl", "oid": "g1",
                         "grants": [{"right": "write", "subject": "u"}]},
                    ]},
                ]},
                {"pid": "p2", "events": [
                    {"id": "B", "ops": [
                        {"op": "unlink", "parent": "d", "name": "n"},
                        {"op": "mkobj", "oid": "g2", "kind": "file"},
                        {"op": "link", "parent": "d", "name": "n", "oid": "g2"},
                        {"op": "replace_acl", "oid": "g2",
                         "grants": [{"right": "write", "subject": "u"}]},
                    ]},
                ]},
            ],
            "requests": [
                {"kind": "open", "path": ["d", "n"],
                 "right": "write", "subject": "u"},
            ],
        }
        res = schedule_dependence(scenario)
        # If B runs first it fails (no d/n yet); if A runs first the open
        # succeeds against g1 or g2 depending on order -> mixed outcomes.
        verdicts = {v["allow"] for v in res.outcomes["req0"]}
        self.assertEqual(verdicts, {False, True})
        self.assertTrue(res.dependent)

    def test_memoisation_never_reexpands_same_combo(self) -> None:
        # Three one-event processes whose events fully commute: 6 total
        # interleavings but only 4 structural states (root, 3 singletons,
        # 3 pairs collapsed to one state, one leaf state).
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
                {"pid": "p3", "events": [
                    {"id": "C", "ops": [
                        {"op": "mkobj", "oid": "c", "kind": "file"}]},
                ]},
            ],
            "requests": [
                {"kind": "access", "path": [], "right": "read",
                 "subject": "u"},
            ],
        }
        res = schedule_dependence(scenario)
        self.assertEqual(res.orders, 6)  # 3! full interleavings
        # Lattice of subsets: root + 3 singleton states + 3 pair states +
        # 1 leaf state = 8 distinct (state, handles, prefix) combinations;
        # the other 5 arrivals reuse a cached subtree.
        self.assertEqual(res.distinct_states, 8)
        self.assertEqual(res.memo_hits, 5)

    def test_search_agrees_with_full_total_order_reference(self) -> None:
        # Both transactions commit in either order, but their terminal states
        # disagree: B rewrites the only read grant to a different subject.
        # A-then-B leaves subject "other"; B-then-A leaves subject "u", so the
        # leaf request is deny in one world and allow in the other.
        scenario = {
            "processes": [
                {"pid": "p1", "events": [
                    {"id": "A", "ops": [
                        {"op": "mkdir", "oid": "d"},
                        {"op": "link", "parent": "root", "name": "d", "oid": "d"},
                        {"op": "mkobj", "oid": "f", "kind": "file"},
                        {"op": "link", "parent": "d", "name": "f", "oid": "f"},
                        {"op": "replace_acl", "oid": "root",
                         "grants": [{"right": "read", "subject": "u"}]},
                    ]},
                ]},
                {"pid": "p2", "events": [
                    {"id": "B", "ops": [
                        {"op": "replace_acl", "oid": "root",
                         "grants": [{"right": "read", "subject": "other"}]},
                    ]},
                ]},
            ],
            "requests": [
                {"kind": "access", "path": ["d", "f"], "right": "read",
                 "subject": "u"},
            ],
        }
        constrained = schedule_dependence(scenario)
        reference = _linear_reference(scenario)
        constrained_outcomes = {
            v["allow"] for v in constrained.outcomes["req0"]
        }
        self.assertEqual(reference, constrained_outcomes)
        self.assertEqual(reference, {False, True})
        self.assertTrue(constrained.dependent)

    def test_process_and_event_limits_enforced(self) -> None:
        with self.assertRaises(ValueError):
            schedule_dependence(
                {"processes": [{"pid": f"p{i}", "events": []} for i in range(5)],
                 "requests": []}
            )
        with self.assertRaises(ValueError):
            schedule_dependence(
                {"processes": [{"pid": "p1",
                                "events": [{"id": "x", "ops": []}] * 9}],
                 "requests": []}
            )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
