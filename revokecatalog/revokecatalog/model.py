"""Persistent catalog state: objects, directory entries, approvals, handles.

The state is a plain in-memory tree of JSON-serialisable containers so that
snapshots are deterministic and canonical hashing is straightforward.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

ROOT_ID = "root"


def entry_key(parent: str, name: str) -> str:
    """Directory entries are addressed by (parent ID, name)."""
    return f"{parent}\u0000{name}"


def split_key(key: str) -> tuple[str, str]:
    parent, name = key.split("\u0000", 1)
    return parent, name


@dataclass
class Handle:
    """An open handle, bound to the security generations seen at open time."""

    hid: str
    oid: str
    right: str
    subject: str
    path: list[str]  # names below root, e.g. ["a", "b", "f"]
    bound_gens: dict[str, int]  # entry key -> generation at open time
    approval_ids: list[str]
    dead: bool = False
    death_reason: Optional[str] = None
    killed_by: Optional[str] = None  # revoked approval id, if permanently dead
    stale: bool = False  # superseded grant: alive but must be explicitly rebound
    stale_reason: Optional[str] = None
    opened_txn: Optional[str] = None

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> "Handle":
        return cls(**data)


class CatalogState:
    """Mutable catalog state. All mutation goes through :mod:`revokecatalog.engine`."""

    def __init__(self) -> None:
        # object id -> {"oid", "kind", "txn"}
        self.objects: dict[str, dict[str, Any]] = {
            ROOT_ID: {"oid": ROOT_ID, "kind": "dir", "txn": "T0"}
        }
        # entry key -> {"key", "parent", "name", "oid", "gen", "txn"}
        self.entries: dict[str, dict[str, Any]] = {}
        self.next_gen: int = 1
        # approval id -> {"aid","oid","right","subject","source","origin_entry",
        #                 "gen","txn","superseded_by","revoked","revoked_txn"}
        self.approvals: dict[str, dict[str, Any]] = {}
        self.next_aid: int = 1
        # handle id -> Handle
        self.handles: dict[str, Handle] = {}
        self.next_hid: int = 1
        self.next_tx: int = 1
        # txn id -> list of applied op dicts (with resolved generated ids)
        self.history: dict[str, list[dict[str, Any]]] = {"T0": []}
        self.committed: list[str] = ["T0"]

    # ------------------------------------------------------------------ basic
    def object_exists(self, oid: str) -> bool:
        return oid in self.objects

    def is_dir(self, oid: str) -> bool:
        obj = self.objects.get(oid)
        return bool(obj) and obj["kind"] == "dir"

    def get_entry(self, parent: str, name: str) -> Optional[dict[str, Any]]:
        return self.entries.get(entry_key(parent, name))

    def children(self, parent: str) -> list[dict[str, Any]]:
        prefix = parent + "\u0000"
        return [e for k, e in self.entries.items() if k.startswith(prefix)]

    def entries_pointing_at(self, oid: str) -> list[dict[str, Any]]:
        return [e for e in self.entries.values() if e["oid"] == oid]

    def new_generation(self) -> int:
        gen = self.next_gen
        self.next_gen += 1
        return gen

    def alloc_aid(self) -> str:
        aid = f"A{self.next_aid}"
        self.next_aid += 1
        return aid

    def alloc_hid(self) -> str:
        hid = f"H{self.next_hid}"
        self.next_hid += 1
        return hid

    # ------------------------------------------------------------- resolution
    def resolve_path(self, path: list[str]) -> Optional[dict[str, Any]]:
        """Walk names from the root; return the terminal entry or None."""
        parent = ROOT_ID
        entry = None
        for name in path:
            entry = self.get_entry(parent, name)
            if entry is None:
                return None
            parent = entry["oid"]
        return entry

    def parent_entries_of(self, oid: str) -> list[dict[str, Any]]:
        """Entries that directly point at ``oid`` (all aliases share an object)."""
        return self.entries_pointing_at(oid)

    def reachable_oid_set(self) -> set[str]:
        seen = {ROOT_ID}
        stack = [ROOT_ID]
        while stack:
            cur = stack.pop()
            for e in self.children(cur):
                if e["oid"] not in seen:
                    seen.add(e["oid"])
                    stack.append(e["oid"])
        return seen

    # ----------------------------------------------------------- serialisation
    def to_json(self) -> dict[str, Any]:
        return {
            "objects": copy.deepcopy(self.objects),
            "entries": copy.deepcopy(self.entries),
            "next_gen": self.next_gen,
            "approvals": copy.deepcopy(self.approvals),
            "next_aid": self.next_aid,
            "handles": {h: hdl.to_json() for h, hdl in self.handles.items()},
            "next_hid": self.next_hid,
            "next_tx": self.next_tx,
            "history": copy.deepcopy(self.history),
            "committed": list(self.committed),
        }

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> "CatalogState":
        st = cls()
        st.objects = copy.deepcopy(data["objects"])
        st.entries = copy.deepcopy(data["entries"])
        st.next_gen = data["next_gen"]
        st.approvals = copy.deepcopy(data["approvals"])
        st.next_aid = data["next_aid"]
        st.handles = {
            h: Handle.from_json(hd) for h, hd in data.get("handles", {}).items()
        }
        st.next_hid = data["next_hid"]
        st.next_tx = data["next_tx"]
        st.history = copy.deepcopy(data["history"])
        st.committed = list(data["committed"])
        return st

    def clone(self) -> "CatalogState":
        return CatalogState.from_json(self.to_json())

    def replace_from(self, other: "CatalogState") -> None:
        """In-place swap of all contents (used to commit a validated scratch)."""
        self.objects = copy.deepcopy(other.objects)
        self.entries = copy.deepcopy(other.entries)
        self.next_gen = other.next_gen
        self.approvals = copy.deepcopy(other.approvals)
        self.next_aid = other.next_aid
        self.handles = copy.deepcopy(other.handles)
        self.next_hid = other.next_hid
        self.next_tx = other.next_tx
        self.history = copy.deepcopy(other.history)
        self.committed = list(other.committed)

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            self.to_json(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

    def hash(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()
