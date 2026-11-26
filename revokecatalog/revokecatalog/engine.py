"""Pure state-transition engine: directory entry moves, aliases, ACL generations.

Every transition takes a :class:`~revokecatalog.model.CatalogState` plus an op
dict and mutates the state in place.  Nothing here touches the disk, which
keeps replay, search and unit testing deterministic.

Operation vocabulary
--------------------
mkobj        {"op":"mkobj","oid":"...","kind":"file|dir"}
mkdir        {"op":"mkdir","oid":"..."}
link         {"op":"link","parent":"...","name":"...","oid":"..."}
unlink       {"op":"unlink","parent":"...","name":"..."}
move         {"op":"move","src_parent","src_name","dst_parent","dst_name"}
replace_acl  {"op":"replace_acl","oid":"...","grants":[{"right","subject"}]}
revoke       {"op":"revoke","aid":"..."}
open         {"op":"open","hid":"...","path":[...],"right":"...","subject":"..."}
rebind       {"op":"rebind","hid":"...","path":[...],"right":"...","subject":"..."}
"""

from __future__ import annotations

import copy
from typing import Any, Optional

from .model import ROOT_ID, CatalogState, Handle, entry_key

# Grant source labels used inside approval records.
SOURCE_SELF = "self"
SOURCE_INHERIT = "inherit"


class CatalogError(Exception):
    """Raised when an op cannot be applied against the current state."""


# ---------------------------------------------------------------------------
# Effective grants / path walking
# ---------------------------------------------------------------------------

def _entry_chain(st: CatalogState, path: list[str]) -> list[dict[str, Any]]:
    """Resolve ``path`` from root, returning every entry walked (in order)."""
    parent = ROOT_ID
    chain: list[dict[str, Any]] = []
    for name in path:
        e = st.get_entry(parent, name)
        if e is None:
            raise CatalogError(f"unreachable path component: {name!r} in {path}")
        chain.append(e)
        parent = e["oid"]
    return chain


def _root_self_grants(st: CatalogState) -> list[dict[str, Any]]:
    out = []
    for a in st.approvals.values():
        if (
            a["oid"] == ROOT_ID
            and a["source"] == SOURCE_SELF
            and not a["revoked"]
            and not a["superseded_by"]
        ):
            out.append(a)
    return out


def grants_along_chain(
    st: CatalogState, chain: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """All currently effective approvals reachable through an entry chain.

    The root object's own grants inherit to every path below it; directory
    objects encountered along the chain inherit to everything beneath them;
    the terminal object's own grants apply to itself.
    """
    effective: list[dict[str, Any]] = list(_root_self_grants(st))
    # Every entry whose *target* is a directory contributes inherited grants.
    for e in chain:
        if st.is_dir(e["oid"]):
            for a in st.approvals.values():
                if (
                    a["oid"] == e["oid"]
                    and a["source"] == SOURCE_SELF
                    and not a["revoked"]
                    and not a["superseded_by"]
                ):
                    inh = dict(a)
                    inh["source"] = SOURCE_INHERIT
                    inh["origin_entry"] = e["key"]
                    effective.append(inh)
    if chain:
        target = chain[-1]["oid"]
        for a in st.approvals.values():
            if (
                a["oid"] == target
                and a["source"] == SOURCE_SELF
                and not a["revoked"]
                and not a["superseded_by"]
                and a not in effective
            ):
                effective.append(a)
    return effective


def _matching_grants(
    grants: list[dict[str, Any]], right: str, subject: str
) -> list[dict[str, Any]]:
    return [g for g in grants if g["right"] == right and g["subject"] == subject]


def check_access(
    st: CatalogState,
    path: list[str],
    right: str,
    subject: str,
    hid: Optional[str] = None,
) -> dict[str, Any]:
    """Adjudicate a request against the *current* persistent state.

    When ``hid`` is given, the existing handle must still be alive and every
    approval it was opened through must remain effective (no revocation, no
    supersession).  A superseded handle is not dead yet but must be explicitly
    rebound via :func:`rebind_handle` before it carries access again.
    """
    try:
        chain = _entry_chain(st, path)
    except CatalogError as exc:
        return {
            "allow": False,
            "reason": "unreachable",
            "detail": str(exc),
            "path": path,
            "right": right,
            "subject": subject,
            "handle": hid,
        }

    grants = _matching_grants(grants_along_chain(st, chain), right, subject)
    if not grants:
        return {
            "allow": False,
            "reason": "no_grant",
            "path": path,
            "right": right,
            "subject": subject,
            "handle": hid,
        }

    if hid is not None:
        h = st.handles.get(hid)
        if h is None:
            return _deny(hid, path, right, subject, "unknown_handle")
        if h.dead:
            return _deny(
                hid, path, right, subject,
                f"dead:{h.death_reason}", h.killed_by,
            )
        if h.stale:
            return _deny(hid, path, right, subject, f"stale:{h.stale_reason}")
        if h.oid != chain[-1]["oid"]:
            return _deny(hid, path, right, subject, "target_reused")
        # Generation binding: the exact parent chain the handle was opened
        # through must be unchanged.
        for e in chain:
            if h.bound_gens.get(e["key"]) != e["gen"]:
                return _deny(hid, path, right, subject, "stale_generation")
        for aid in h.approval_ids:
            a = st.approvals.get(aid)
            if a is None or a["revoked"]:
                return _deny(hid, path, right, subject, "approval_revoked", aid)
            if a["superseded_by"]:
                return _deny(hid, path, right, subject, "approval_superseded")
            if not any(g["aid"] == aid for g in grants):
                return _deny(hid, path, right, subject, "grant_no_longer_on_path")

    return {
        "allow": True,
        "reason": "granted",
        "path": path,
        "right": right,
        "subject": subject,
        "handle": hid,
        "oid": chain[-1]["oid"],
        "approval_ids": sorted(g["aid"] for g in grants),
        "chain": [e["key"] for e in chain],
        "gens": {e["key"]: e["gen"] for e in chain},
    }


def _deny(
    hid: Optional[str],
    path: list[str],
    right: str,
    subject: str,
    reason: str,
    killed_by: Optional[str] = None,
) -> dict[str, Any]:
    out = {
        "allow": False,
        "reason": reason,
        "path": path,
        "right": right,
        "subject": subject,
        "handle": hid,
    }
    if killed_by:
        out["killed_by"] = killed_by
    return out


# ---------------------------------------------------------------------------
# Handle lifecycle
# ---------------------------------------------------------------------------

def open_handle(
    st: CatalogState,
    path: list[str],
    right: str,
    subject: str,
    hid: Optional[str] = None,
    txn: Optional[str] = None,
) -> Handle:
    """Open a handle after auditing the full parent chain and terminal ACL."""
    chain = _entry_chain(st, path)
    grants = _matching_grants(grants_along_chain(st, chain), right, subject)
    if not grants:
        raise CatalogError(f"open denied: no grant for {subject}/{right} on {path}")
    if hid is None:
        hid = st.alloc_hid()
    if hid in st.handles:
        raise CatalogError(f"handle id already in use: {hid}")
    h = Handle(
        hid=hid,
        oid=chain[-1]["oid"],
        right=right,
        subject=subject,
        path=list(path),
        bound_gens={e["key"]: e["gen"] for e in chain},
        approval_ids=sorted(g["aid"] for g in grants),
        opened_txn=txn,
    )
    st.handles[hid] = h
    return h


def rebind_handle(
    st: CatalogState,
    hid: str,
    path: list[str],
    right: str,
    subject: str,
) -> Handle:
    """Re-audit and rebuild an old handle on an explicit replacement path.

    A handle whose approval was *revoked* is permanently dead and can never be
    rebound.  A merely superseded/stale handle may be rebound once the new path
    and current ACLs verify, rebuilding its bound generations.
    """
    h = st.handles.get(hid)
    if h is None:
        raise CatalogError(f"unknown handle: {hid}")
    if h.dead:
        raise CatalogError(
            f"handle {hid} permanently dead ({h.death_reason}"
            + (f" by {h.killed_by}" if h.killed_by else "")
            + ")"
        )
    # An old approval that got revoked makes the handle unsalvageable, even if
    # the same path/ACL shape was restored afterwards.
    for aid in h.approval_ids:
        a = st.approvals.get(aid)
        if a is not None and a["revoked"]:
            h.dead = True
            h.death_reason = "approval_revoked"
            h.killed_by = aid
            raise CatalogError(f"handle {hid} killed by revocation of {aid}")

    chain = _entry_chain(st, path)
    grants = _matching_grants(grants_along_chain(st, chain), right, subject)
    if not grants:
        raise CatalogError(f"rebind denied: no grant for {subject}/{right} on {path}")

    h.oid = chain[-1]["oid"]
    h.right = right
    h.subject = subject
    h.path = list(path)
    h.bound_gens = {e["key"]: e["gen"] for e in chain}
    h.approval_ids = sorted(g["aid"] for g in grants)
    # Explicit re-verification on the replacement path clears staleness.
    h.stale = False
    h.stale_reason = None
    return h


# ---------------------------------------------------------------------------
# Structural ops
# ---------------------------------------------------------------------------

def _add_entry(
    st: CatalogState, parent: str, name: str, oid: str, txn: Optional[str]
) -> dict[str, Any]:
    if not st.object_exists(parent):
        raise CatalogError(f"unknown parent object: {parent}")
    if not st.is_dir(parent):
        raise CatalogError(f"parent is not a directory: {parent}")
    key = entry_key(parent, name)
    if key in st.entries:
        raise CatalogError(f"directory entry exists: {parent}/{name}")
    if not st.object_exists(oid):
        raise CatalogError(f"unknown target object: {oid}")
    # Linking a directory beneath one of its own descendants would make the
    # subtree permanently unreachable from root.
    if st.is_dir(oid) and _would_create_cycle(st, oid, parent):
        raise CatalogError("link would create a directory cycle")
    e = {
        "key": key,
        "parent": parent,
        "name": name,
        "oid": oid,
        "gen": st.new_generation(),
        "txn": txn,
    }
    st.entries[key] = e
    return e


def _would_create_cycle(st: CatalogState, dir_oid: str, dst_parent: str) -> bool:
    """Moving directory ``dir_oid`` under ``dst_parent`` must not form a cycle."""
    # BFS descendants of dir_oid; dst_parent must not be one of them.
    seen = {dir_oid}
    stack = [dir_oid]
    while stack:
        cur = stack.pop()
        for e in st.children(cur):
            if e["oid"] not in seen:
                seen.add(e["oid"])
                stack.append(e["oid"])
    return dst_parent in seen


def _kill_handles_via_entry(st: CatalogState, key: str, reason: str) -> None:
    """Handles whose opened path crosses ``key`` go stale on an entry change.

    Only an approval revocation kills a handle permanently; entry moves leave
    the object alive under another name, so these handles are rebindable once
    a replacement path is explicitly verified.
    """
    for h in st.handles.values():
        if not h.dead and not h.stale and key in h.bound_gens:
            h.stale = True
            h.stale_reason = reason


def _revoke_aid(st: CatalogState, aid: str, txn: Optional[str]) -> None:
    a = st.approvals.get(aid)
    if a is None:
        raise CatalogError(f"unknown approval: {aid}")
    if a["revoked"]:
        return  # idempotent replay
    a["revoked"] = True
    a["revoked_txn"] = txn
    # Permanent kill of every live handle that depended on this approval,
    # across every alias / shared ancestor.
    for h in st.handles.values():
        if not h.dead and aid in h.approval_ids:
            h.dead = True
            h.death_reason = "approval_revoked"
            h.killed_by = aid


def apply_op(st: CatalogState, op: dict[str, Any], txn: Optional[str] = None) -> dict[str, Any]:
    """Apply one op to ``st``; returns an echo dict incl. generated IDs."""
    kind = op.get("op")
    echo = copy.deepcopy(op)

    if kind == "mkobj":
        oid = op["oid"]
        if oid in st.objects:
            raise CatalogError(f"object exists: {oid}")
        st.objects[oid] = {"oid": oid, "kind": op.get("kind", "file"), "txn": txn}

    elif kind == "mkdir":
        oid = op["oid"]
        if oid in st.objects:
            raise CatalogError(f"object exists: {oid}")
        st.objects[oid] = {"oid": oid, "kind": "dir", "txn": txn}

    elif kind == "link":
        _add_entry(st, op["parent"], op["name"], op["oid"], txn)

    elif kind == "unlink":
        key = entry_key(op["parent"], op["name"])
        e = st.entries.pop(key, None)
        if e is None:
            raise CatalogError(f"no such entry: {op['parent']}/{op['name']}")
        _kill_handles_via_entry(st, key, "entry_removed")
        # The object keeps its stable ID even when fully detached; creating a
        # same-named successor later yields a *new* object ID.

    elif kind == "move":
        src_key = entry_key(op["src_parent"], op["src_name"])
        e = st.entries.get(src_key)
        if e is None:
            raise CatalogError(
                f"no such entry: {op['src_parent']}/{op['src_name']}"
            )
        dst_key = entry_key(op["dst_parent"], op["dst_name"])
        if dst_key in st.entries:
            raise CatalogError(
                f"destination exists: {op['dst_parent']}/{op['dst_name']}"
            )
        if st.is_dir(e["oid"]) and _would_create_cycle(st, e["oid"], op["dst_parent"]):
            raise CatalogError("move would create a directory cycle")
        moved_oid = e["oid"]
        del st.entries[src_key]
        new_e = {
            "key": dst_key,
            "parent": op["dst_parent"],
            "name": op["dst_name"],
            "oid": moved_oid,
            "gen": st.new_generation(),
            "txn": txn,
        }
        st.entries[dst_key] = new_e
        # Handles through either the old or new slot are stale.
        _kill_handles_via_entry(st, src_key, "entry_moved")
        _kill_handles_via_entry(st, dst_key, "entry_moved")
        echo["moved_oid"] = moved_oid

    elif kind == "replace_acl":
        oid = op["oid"]
        if not st.object_exists(oid):
            raise CatalogError(f"unknown object: {oid}")
        # Supersede every current self grant on this object.  Superseded grants
        # remain in the journal forever for audit, but carry no access.
        for a in st.approvals.values():
            if (
                a["oid"] == oid
                and a["source"] == SOURCE_SELF
                and not a["superseded_by"]
                and not a["revoked"]
            ):
                a["superseded_by"] = txn
        new_aids: list[str] = []
        for g in op.get("grants", []):
            aid = st.alloc_aid()
            st.approvals[aid] = {
                "aid": aid,
                "oid": oid,
                "right": g["right"],
                "subject": g["subject"],
                "source": SOURCE_SELF,
                "origin_entry": None,
                "gen": st.next_gen,
                "txn": txn,
                "superseded_by": None,
                "revoked": False,
                "revoked_txn": None,
            }
            new_aids.append(aid)
        echo["new_aids"] = new_aids
        # Handles depending on superseded grants go *stale* (not dead): they
        # may be explicitly rebound after re-verifying the replacement path.
        for h in st.handles.values():
            if h.dead or h.stale:
                continue
            if any(
                st.approvals.get(aid, {}).get("superseded_by")
                for aid in h.approval_ids
            ):
                h.stale = True
                h.stale_reason = "approval_superseded"

    elif kind == "revoke":
        _revoke_aid(st, op["aid"], txn)

    elif kind == "open":
        h = open_handle(
            st,
            op["path"],
            op["right"],
            op["subject"],
            hid=op.get("hid"),
            txn=txn,
        )
        echo["hid"] = h.hid

    elif kind == "rebind":
        h = rebind_handle(st, op["hid"], op["path"], op["right"], op["subject"])
        echo["hid"] = h.hid

    else:
        raise CatalogError(f"unknown op: {kind!r}")

    return echo


def apply_transaction(
    st: CatalogState, txn: dict[str, Any], txn_id: Optional[str] = None
) -> list[dict[str, Any]]:
    """Apply all writes of a transaction atomically (in-memory).

    On failure the state is untouched, so partially applied transactions never
    leak.  Returns the per-op echoes (generated IDs included).
    """
    txn_id = txn_id or txn.get("id")
    if txn_id and txn_id in st.history:
        raise CatalogError(f"transaction already applied: {txn_id}")
    scratch = st.clone()
    echoes: list[dict[str, Any]] = []
    for op in txn.get("ops", []):
        echoes.append(apply_op(scratch, op, txn_id))
    # All ops validated: commit the scratch contents back into ``st``.
    st.replace_from(scratch)
    if txn_id:
        st.history[txn_id] = echoes
        if txn_id not in st.committed:
            st.committed.append(txn_id)
    return echoes
