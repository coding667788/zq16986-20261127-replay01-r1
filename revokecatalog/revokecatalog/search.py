"""Small-scale search over maintenance processes with local (per-process) order.

Each process is an ordered list of transactions (its replay queue).  The only
ordering constraint is FIFO inside one process; transactions of different
processes may interleave arbitrarily.  The search enumerates every distinct
*total order* reachable under those constraints and, at every terminal state,
adjudicates a fixed set of requests.

Memoisation guarantees the same combination of (canonical persistent state,
live handle set, consumed input prefixes) is never expanded twice, so
commutative interleavings collapse instead of exploding.

Scenario format::

    {
      "processes": [
        {"pid": "p1", "events": [ {txn}, {txn}, ... ]},   # <= 8 events each
        ...                                                # <= 4 processes
      ],
      "requests": [
        {"kind": "access"|"open"|"rebind",
         "path": [...], "right": "r", "subject": "s",
         "hid": "H1"}
      ]
    }
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Optional

from .engine import (
    CatalogError,
    apply_transaction,
    check_access,
    open_handle,
    rebind_handle,
)
from .model import CatalogState


@dataclass
class SearchResult:
    dependent: bool
    outcomes: dict[str, list[dict[str, Any]]]
    orders: int
    distinct_states: int
    memo_hits: int
    traces: list[dict[str, Any]]

    def to_json(self) -> dict[str, Any]:
        return {
            "schedule_dependent": self.dependent,
            "outcomes": self.outcomes,
            "total_orders_explored": self.orders,
            "distinct_states_expanded": self.distinct_states,
            "memo_hits": self.memo_hits,
            "traces": self.traces,
        }


def _structural_fingerprint(st: CatalogState) -> str:
    """Hash of the *visible* catalog, independent of txn bookkeeping.

    Two interleavings that converge on the same objects, entries, approvals
    and handle bindings must collapse onto one search node even though their
    transaction histories carry different ids/order.  Allocation counters
    (``next_gen``/``next_aid``/``next_hid``) are deliberately excluded: they
    advance identically regardless of interleaving and would otherwise make
    semantically equal states look distinct.
    """
    payload = {
        "objects": st.objects,
        "entries": st.entries,
        "approvals": st.approvals,
        "handles": {hid: h.to_json() for hid, h in st.handles.items()},
    }
    import json as _json

    return _json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _live_handle_signature(st: CatalogState) -> tuple[tuple[str, str], ...]:
    """Live handles, reduced to the binding that distinguishes them."""
    sig = []
    for hid in sorted(st.handles):
        h = st.handles[hid]
        sig.append(
            (
                hid,
                "dead" if h.dead else "alive",
                h.oid,
                h.right,
                h.subject,
                ",".join(h.path),
                ",".join(sorted(h.approval_ids)),
                ",".join(f"{k}:{v}" for k, v in sorted(h.bound_gens.items())),
            )
        )
    return tuple(sig)


def _memo_key(st: CatalogState, consumed: tuple[int, ...]) -> str:
    """Identity of a search node: persistent state + live handles + input prefix.

    The structural fingerprint covers objects, entries, approvals and handle
    bindings (live/dead/stale) while ignoring transaction bookkeeping, so
    interleavings that converge on the same catalog through different txn ids
    still collapse.  Pairing it with the consumed prefix guarantees the same
    combination is never expanded twice - exactly the memoisation the
    specification requires - without pruning paths that still hold events.
    """
    h = hashlib.sha256()
    h.update(_structural_fingerprint(st).encode("utf-8"))
    h.update(b"|")
    h.update(repr(consumed).encode("ascii"))
    h.update(b"|")
    for row in _live_handle_signature(st):
        h.update(repr(row).encode("utf-8"))
        h.update(b";")
    return h.hexdigest()


def _adjudicate(st: CatalogState, req: dict[str, Any]) -> dict[str, Any]:
    kind = req.get("kind", "access")
    base = {
        "kind": kind,
        "path": req.get("path", []),
        "right": req.get("right"),
        "subject": req.get("subject"),
    }
    try:
        if kind == "open":
            h = open_handle(
                st, req["path"], req["right"], req["subject"],
                hid=req.get("hid"),
            )
            return {**base, "allow": True, "hid": h.hid,
                    "approval_ids": h.approval_ids}
        if kind == "rebind":
            h = rebind_handle(
                st, req["hid"], req["path"], req["right"], req["subject"]
            )
            return {**base, "allow": True, "hid": h.hid,
                    "approval_ids": h.approval_ids}
        verdict = check_access(
            st, req["path"], req["right"], req["subject"], hid=req.get("hid")
        )
        return {**base, "allow": verdict["allow"], "reason": verdict["reason"]}
    except CatalogError as exc:
        return {**base, "allow": False, "reason": str(exc)}


def schedule_dependence(scenario: dict[str, Any]) -> SearchResult:
    procs = scenario["processes"]
    if len(procs) > 4:
        raise ValueError("at most 4 processes are supported")
    for p in procs:
        if len(p["events"]) > 8:
            raise ValueError("each process holds at most 8 replay events")
    requests = scenario["requests"]
    base = CatalogState.from_json(scenario["initial_state"]) if scenario.get(
        "initial_state"
    ) else CatalogState()

    n = [len(p["events"]) for p in procs]
    # memo key -> list of leaf verdicts already computed for this exact
    # (persistent state, live handles, input prefix) combination.
    memo: dict[str, list[list[bool]]] = {}
    memo_hits = 0
    distinct = 0
    orders = 0
    traces: list[dict[str, Any]] = []
    outcomes: dict[str, list[dict[str, Any]]] = {
        f"req{i}": [] for i in range(len(requests))
    }

    def dfs(
        st: CatalogState,
        consumed: list[int],
        order: list[str],
    ) -> list[list[bool]]:
        """Return the leaf verdict rows reachable beneath this node."""
        nonlocal memo_hits, distinct, orders
        prefix = tuple(consumed)
        key = _memo_key(st, prefix)
        if key in memo:
            # Same combination already expanded once: every full order routed
            # through here still counts as a distinct order, and its leaf
            # verdicts are reused verbatim.
            memo_hits += 1
            for leaf_allows in memo[key]:
                orders += 1
                leaf = {"order": list(order), "memoized": True}
                for ri, allow in enumerate(leaf_allows):
                    leaf[f"req{ri}"] = allow
                    outcomes[f"req{ri}"].append(
                        {"allow": allow, "memoized": True}
                    )
                traces.append(leaf)
            return list(memo[key])
        distinct += 1
        local_leaves: list[list[bool]] = []
        memo[key] = local_leaves

        ready = [i for i in range(len(procs)) if consumed[i] < n[i]]
        if not ready:
            orders += 1
            leaf = {"order": list(order)}
            allows: list[bool] = []
            for ri, req in enumerate(requests):
                verdict = _adjudicate(st, req)
                outcomes[f"req{ri}"].append(verdict)
                leaf[f"req{ri}"] = verdict["allow"]
                allows.append(verdict["allow"])
            traces.append(leaf)
            local_leaves.append(allows)
            return list(local_leaves)

        for pid in ready:
            txn = procs[pid]["events"][consumed[pid]]
            nxt = st.clone()
            txn_id = txn.get("id") or f"{procs[pid]['pid']}-e{consumed[pid]}"
            try:
                apply_transaction(nxt, txn, txn_id)
            except CatalogError as exc:
                # An event that cannot apply in this interleaving is a real
                # divergence: adjudicate the requests against the state *as it
                # stands* and record this as a terminal branch.
                orders += 1
                leaf = {
                    "order": list(order) + [f"{procs[pid]['pid']}:{txn_id}"],
                    "error": str(exc),
                }
                allows = []
                for ri, req in enumerate(requests):
                    verdict = _adjudicate(st, req)
                    outcomes[f"req{ri}"].append(verdict)
                    leaf[f"req{ri}"] = verdict["allow"]
                    allows.append(verdict["allow"])
                traces.append(leaf)
                local_leaves.append(allows)
                continue
            nxt_consumed = list(consumed)
            nxt_consumed[pid] += 1
            child_leaves = dfs(
                nxt, nxt_consumed,
                order + [f"{procs[pid]['pid']}:{txn_id}"],
            )
            local_leaves.extend(child_leaves)
        return list(local_leaves)

    dfs(base, [0] * len(procs), [])

    dependent = False
    for key, verdicts in outcomes.items():
        allows = {v["allow"] for v in verdicts}
        if len(allows) > 1:
            dependent = True

    return SearchResult(
        dependent=dependent,
        outcomes=outcomes,
        orders=orders,
        distinct_states=distinct,
        memo_hits=memo_hits,
        traces=traces,
    )
