"""Audit: shortest proof chains and historical snapshot queries."""

from __future__ import annotations

from collections import deque
from typing import Any, Optional

from .model import ROOT_ID, CatalogState, entry_key
from .engine import grants_along_chain, _matching_grants


def reachable_ancestors(st: CatalogState, oid: str) -> list[list[dict[str, Any]]]:
    """All entry chains from root that currently reach ``oid`` (any alias)."""
    results: list[list[dict[str, Any]]] = []
    # BFS over (current object id, chain of entries).
    queue: deque[tuple[str, list[dict[str, Any]]]] = deque()
    queue.append((ROOT_ID, []))
    seen_objects = {ROOT_ID}
    while queue:
        cur, chain = queue.popleft()
        for e in st.children(cur):
            nxt = e["oid"]
            new_chain = chain + [e]
            if nxt == oid:
                results.append(new_chain)
            # Objects are revisitable through aliases, but keep the traversal
            # finite by tracking (object, chain length) implicitly via visited
            # edges: directory entries form no cycles by construction.
            if nxt not in seen_objects or nxt == oid:
                seen_objects.add(nxt)
                queue.append((nxt, new_chain))
    return results


def proof_for_path(
    st: CatalogState, path: list[str], right: str, subject: str
) -> dict[str, Any]:
    """Audit one explicit path and return its proof chain."""
    parent = ROOT_ID
    chain: list[dict[str, Any]] = []
    for name in path:
        e = st.get_entry(parent, name)
        if e is None:
            return {
                "allow": False,
                "reason": "unreachable",
                "path": path,
                "right": right,
                "subject": subject,
            }
        chain.append(e)
        parent = e["oid"]

    grants = _matching_grants(grants_along_chain(st, chain), right, subject)
    if not grants:
        return {
            "allow": False,
            "reason": "no_grant",
            "path": path,
            "oid": chain[-1]["oid"] if chain else ROOT_ID,
            "right": right,
            "subject": subject,
            "chain": [e["key"] for e in chain],
        }
    # Prefer the nearest grant (shortest proof): grants are ordered root-first
    # by grants_along_chain, so the last matching one is closest to the target.
    best = grants[-1]
    return {
        "allow": True,
        "path": path,
        "oid": chain[-1]["oid"] if chain else ROOT_ID,
        "right": right,
        "subject": subject,
        "approval_ids": sorted(g["aid"] for g in grants),
        "proof_approval": best["aid"],
        "proof_source": best["source"],
        "proof_origin_entry": best.get("origin_entry"),
        "chain": [e["key"] for e in chain],
        "gens": {e["key"]: e["gen"] for e in chain},
        "length": len(chain),
    }


def proof_for_object(
    st: CatalogState, oid: str, right: str, subject: str
) -> dict[str, Any]:
    """Find the *shortest* proof chain over every alias reaching ``oid``.

    BFS by path length; the first chain whose effective grants satisfy the
    request is the shortest proof.
    """
    if oid == ROOT_ID:
        return proof_for_path(st, [], right, subject)

    queue: deque[tuple[str, list[dict[str, Any]]]] = deque()
    queue.append((ROOT_ID, []))
    visited_edges: set[str] = set()
    fallback: list[dict[str, Any]] = []

    while queue:
        cur, chain = queue.popleft()
        for e in st.children(cur):
            if e["key"] in visited_edges:
                continue
            visited_edges.add(e["key"])
            nxt = e["oid"]
            new_chain = chain + [e]
            if nxt == oid:
                grants = _matching_grants(
                    grants_along_chain(st, new_chain), right, subject
                )
                if grants:
                    best = grants[-1]
                    return {
                        "allow": True,
                        "oid": oid,
                        "right": right,
                        "subject": subject,
                        "path": [x["name"] for x in new_chain],
                        "approval_ids": sorted(g["aid"] for g in grants),
                        "proof_approval": best["aid"],
                        "proof_source": best["source"],
                        "proof_origin_entry": best.get("origin_entry"),
                        "chain": [x["key"] for x in new_chain],
                        "gens": {x["key"]: x["gen"] for x in new_chain},
                        "length": len(new_chain),
                    }
                fallback.append(
                    {
                        "oid": oid,
                        "path": [x["name"] for x in new_chain],
                        "chain": [x["key"] for x in new_chain],
                    }
                )
            queue.append((nxt, new_chain))

    return {
        "allow": False,
        "reason": "no_grant" if fallback else "unreachable",
        "oid": oid,
        "right": right,
        "subject": subject,
        "alias_paths": fallback,
    }
