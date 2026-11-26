"""Generate the synthetic world, transactions and search scenarios.

Outputs JSON files under ``data/`` (path passed as the first argument):

* ``world_init.json``      - bootstrap transactions that build the tree
* ``transactions.json``    - the full replay/audit story, txn by txn
* ``search_scenarios.json``- schedule-dependence scenarios (2-4 processes)
* ``cli_requests.json``    - example request payloads for every CLI subcommand

The world is fully synthetic: every object ID, approval ID and handle ID is
minted by the catalog itself or fixed in advance for determinism.
"""

from __future__ import annotations

import json
import os
import sys

WORLD_TXNS = [
    {
        "id": "T1",
        "desc": "directory skeleton: /conf, /conf/policies, /work",
        "ops": [
            {"op": "mkdir", "oid": "conf"},
            {"op": "mkdir", "oid": "policies"},
            {"op": "mkdir", "oid": "work"},
            {"op": "link", "parent": "root", "name": "conf", "oid": "conf"},
            {"op": "link", "parent": "root", "name": "work", "oid": "work"},
            {"op": "link", "parent": "conf", "name": "policies", "oid": "policies"},
        ],
    },
    {
        "id": "T2",
        "desc": "objects: policy file f1, data file f2; f2 gets two aliases",
        "ops": [
            {"op": "mkobj", "oid": "f1", "kind": "file"},
            {"op": "mkobj", "oid": "f2", "kind": "file"},
            {"op": "link", "parent": "policies", "name": "current.json", "oid": "f1"},
            {"op": "link", "parent": "work", "name": "report.bin", "oid": "f2"},
            # second mount of the same object f2 (alias, shared ancestor root)
            {"op": "link", "parent": "policies", "name": "report-mirror.bin", "oid": "f2"},
        ],
    },
    {
        "id": "T3",
        "desc": "ACL: root grants reader read (inherited), f1 grants editor write",
        "ops": [
            {"op": "replace_acl", "oid": "root",
             "grants": [{"right": "read", "subject": "reader"},
                        {"right": "read", "subject": "auditor"}]},
            {"op": "replace_acl", "oid": "f1",
             "grants": [{"right": "write", "subject": "editor"}]},
            {"op": "replace_acl", "oid": "work",
             "grants": [{"right": "write", "subject": "worker"}]},
        ],
    },
    {
        "id": "T4",
        "desc": "open handles through two alias paths",
        "ops": [
            {"op": "open", "hid": "H1", "path": ["conf", "policies", "current.json"],
             "right": "read", "subject": "reader"},
            {"op": "open", "hid": "H2", "path": ["work", "report.bin"],
             "right": "read", "subject": "auditor"},
        ],
    },
    {
        "id": "T5",
        "desc": "rename inside one transaction: policies/current.json -> current-v2.json",
        "ops": [
            {"op": "move", "src_parent": "policies", "src_name": "current.json",
             "dst_parent": "policies", "dst_name": "current-v2.json"},
        ],
    },
    {
        "id": "T6",
        "desc": "multi-object ACL replacement in one transaction + rebind "
                "both handles onto the fresh grant generations",
        "ops": [
            {"op": "replace_acl", "oid": "root",
             "grants": [{"right": "read", "subject": "reader"},
                        {"right": "read", "subject": "auditor"}]},
            {"op": "replace_acl", "oid": "f1",
             "grants": [{"right": "read", "subject": "reader"},
                        {"right": "write", "subject": "editor"}]},
            {"op": "rebind", "hid": "H1",
             "path": ["conf", "policies", "current-v2.json"],
             "right": "read", "subject": "reader"},
            {"op": "rebind", "hid": "H2",
             "path": ["work", "report.bin"],
             "right": "read", "subject": "auditor"},
        ],
    },
    {
        "id": "T7",
        "desc": "explicit revocation of the auditor root grant rebuilt in T6 "
                "(A6); H2 depends on it and dies permanently even if the same "
                "path/ACL shape is restored later",
        "ops": [
            # T3 minted A1 (root reader), A2 (root auditor), A3 (f1 editor).
            # T6 supersedes A1/A3 and mints A5 (root reader), A6 (root
            # auditor), A7 (f1 reader), A8 (f1 write).  After the T6 rebinds
            # H1 depends on A5/A7 and H2 on the inherited auditor grant A6.
            # Revoking A6 kills H2 across every alias of its target object.
            {"op": "revoke", "aid": "A6"},
        ],
    },
    {
        "id": "T8",
        "desc": "delete-and-reuse: unlink report.bin, create fresh object with same name",
        "ops": [
            {"op": "unlink", "parent": "work", "name": "report.bin"},
            {"op": "mkobj", "oid": "f3", "kind": "file"},
            {"op": "link", "parent": "work", "name": "report.bin", "oid": "f3"},
        ],
    },
    {
        "id": "T9",
        "desc": "temporarily unreachable directory: detach conf, then reattach",
        "ops": [
            {"op": "unlink", "parent": "root", "name": "conf"},
            {"op": "link", "parent": "root", "name": "conf", "oid": "conf"},
        ],
    },
]


SEARCH_SCENARIOS = [
    {
        "name": "convergent-rename-revoke",
        "desc": "rename and revoke commute on the final allow/deny verdict",
        "processes": [
            {"pid": "p1", "events": [
                {"id": "S1", "ops": [
                    {"op": "mkdir", "oid": "d1"},
                    {"op": "link", "parent": "root", "name": "d1", "oid": "d1"},
                    {"op": "mkobj", "oid": "g1", "kind": "file"},
                    {"op": "link", "parent": "d1", "name": "g", "oid": "g1"},
                    {"op": "replace_acl", "oid": "root",
                     "grants": [{"right": "read", "subject": "alice"}]},
                    {"op": "open", "hid": "HS1",
                     "path": ["d1", "g"], "right": "read", "subject": "alice"},
                ]},
            ]},
            {"pid": "p2", "events": [
                {"id": "S2", "ops": [
                    {"op": "move", "src_parent": "d1", "src_name": "g",
                     "dst_parent": "d1", "dst_name": "g-renamed"},
                ]},
                {"id": "S3", "ops": [
                    {"op": "revoke", "aid": "A1"},
                ]},
            ]},
        ],
        "requests": [
            {"kind": "access", "path": ["d1", "g"], "right": "read",
             "subject": "alice", "hid": "HS1"},
        ],
    },
    {
        "name": "schedule-dependent-delete-reuse",
        "desc": "whether reader reaches g1 vs the fresh g2 depends on interleaving",
        "processes": [
            {"pid": "p1", "events": [
                {"id": "D1", "ops": [
                    {"op": "mkdir", "oid": "dd"},
                    {"op": "link", "parent": "root", "name": "dd", "oid": "dd"},
                    {"op": "mkobj", "oid": "g1", "kind": "file"},
                    {"op": "link", "parent": "dd", "name": "name", "oid": "g1"},
                    {"op": "replace_acl", "oid": "root",
                     "grants": [{"right": "read", "subject": "bob"}]},
                    {"op": "replace_acl", "oid": "g1",
                     "grants": [{"right": "write", "subject": "bob"}]},
                ]},
            ]},
            {"pid": "p2", "events": [
                {"id": "D2", "ops": [
                    {"op": "unlink", "parent": "dd", "name": "name"},
                    {"op": "mkobj", "oid": "g2", "kind": "file"},
                    {"op": "link", "parent": "dd", "name": "name", "oid": "g2"},
                    {"op": "replace_acl", "oid": "g2",
                     "grants": [{"right": "write", "subject": "bob"}]},
                ]},
            ]},
        ],
        "requests": [
            {"kind": "open", "path": ["dd", "name"],
             "right": "write", "subject": "bob"},
            {"kind": "access", "path": ["dd", "name"],
             "right": "read", "subject": "bob"},
        ],
    },
    {
        "name": "four-process-contention",
        "desc": "four processes, <=8 events each, sharing one directory",
        "processes": [
            {"pid": "p1", "events": [
                {"id": "F1", "ops": [
                    {"op": "mkdir", "oid": "shared"},
                    {"op": "link", "parent": "root", "name": "shared", "oid": "shared"},
                    {"op": "replace_acl", "oid": "shared",
                     "grants": [{"right": "read", "subject": "team"}]},
                ]},
            ]},
            {"pid": "p2", "events": [
                {"id": "F2", "ops": [
                    {"op": "mkobj", "oid": "x1", "kind": "file"},
                    {"op": "link", "parent": "shared", "name": "x1", "oid": "x1"},
                ]},
            ]},
            {"pid": "p3", "events": [
                {"id": "F3", "ops": [
                    {"op": "mkobj", "oid": "x2", "kind": "file"},
                    {"op": "link", "parent": "shared", "name": "x2", "oid": "x2"},
                ]},
            ]},
            {"pid": "p4", "events": [
                {"id": "F4", "ops": [
                    {"op": "open", "hid": "HF4", "path": ["shared", "x1"],
                     "right": "read", "subject": "team"},
                ]},
            ]},
        ],
        "requests": [
            {"kind": "access", "path": ["shared", "x1"],
             "right": "read", "subject": "team", "hid": "HF4"},
        ],
    },
]


def cli_requests(root: str) -> dict[str, list[dict[str, Any]]]:
    return {
        "init": [{"root": root}],
        "submit": [
            {"root": root, "transaction": WORLD_TXNS[0]},
            {"root": root, "transaction": WORLD_TXNS[1]},
            {"root": root, "transaction": WORLD_TXNS[2]},
            {"root": root, "transaction": WORLD_TXNS[3]},
        ],
        "recover": [{"root": root}],
        "access": [
            {"root": root, "path": ["conf", "policies", "current.json"],
             "right": "read", "subject": "reader", "hid": "H1"},
        ],
        "audit": [
            {"root": root, "path": ["work", "report.bin"],
             "right": "read", "subject": "auditor"},
            {"root": root, "at_txn": "T3",
             "path": ["conf", "policies", "current.json"],
             "right": "read", "subject": "reader"},
        ],
        "receipt": [{"root": root, "txn": "T1"}],
        "crashpoints": [
            {"txn_id": "T1", "transaction": WORLD_TXNS[0]},
        ],
    }


def main(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    root = os.path.join(out_dir, "catalog-disk")
    payloads = {
        "world_init.json": WORLD_TXNS[:3],
        "transactions.json": WORLD_TXNS,
        "search_scenarios.json": SEARCH_SCENARIOS,
        "cli_requests.json": cli_requests(root),
    }
    for name, payload in payloads.items():
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
    print(f"wrote {len(payloads)} files to {out_dir}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data")
