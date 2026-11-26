"""JSON command line interface for revokecatalog.

Every subcommand reads a JSON request file (or stdin) and prints one JSON
object on stdout.  Non-zero exit codes carry a JSON error object.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from .audit import proof_for_object, proof_for_path
from .disk import CrashInjected
from .engine import CatalogError, check_access
from .journal import (
    CRASH_POINTS,
    load_state,
    read_receipt,
    recover,
    save_snapshot,
    submit_transaction,
    open_disk,
)
from .search import schedule_dependence


def _load_request(path: str) -> dict[str, Any]:
    if path == "-":
        return json.load(sys.stdin)
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _emit(obj: Any, code: int = 0) -> int:
    json.dump(obj, sys.stdout, ensure_ascii=False, sort_keys=True, indent=2)
    sys.stdout.write("\n")
    return code


def cmd_init(args: argparse.Namespace) -> int:
    req = _load_request(args.request)
    disk = open_disk(req["root"])
    st = load_state(disk)
    save_snapshot(disk, st)
    return _emit({"ok": True, "root": req["root"], "state_hash": st.hash()})


def cmd_submit(args: argparse.Namespace) -> int:
    req = _load_request(args.request)
    if "root" not in req or "transaction" not in req:
        return _emit(
            {"ok": False, "error": "request needs 'root' and 'transaction'"},
            code=3,
        )
    disk = open_disk(req["root"], crash_at=req.get("crash_at"))
    st = load_state(disk)
    try:
        receipt = submit_transaction(disk, st, req["transaction"])
        return _emit(receipt)
    except CrashInjected as exc:
        return _emit(
            {"ok": False, "crash": True, "point": exc.point}, code=2
        )
    except CatalogError as exc:
        return _emit({"ok": False, "error": str(exc)}, code=3)


def cmd_recover(args: argparse.Namespace) -> int:
    req = _load_request(args.request)
    disk = open_disk(req["root"])
    st, report = recover(disk)
    return _emit(
        {
            "ok": True,
            "state_hash": st.hash(),
            "committed": st.committed,
            "report": report,
        }
    )


def cmd_access(args: argparse.Namespace) -> int:
    req = _load_request(args.request)
    disk = open_disk(req["root"])
    st, _ = recover(disk)  # live access always uses current durable state
    verdict = check_access(
        st,
        req["path"],
        req["right"],
        req["subject"],
        hid=req.get("hid"),
    )
    return _emit(verdict)


def cmd_audit(args: argparse.Namespace) -> int:
    req = _load_request(args.request)
    disk = open_disk(req["root"])
    st, _ = recover(disk)
    if "at_txn" in req:
        # Historical query: replay the world up to and including at_txn onto a
        # scratch state, leaving the live snapshot untouched.
        target = req["at_txn"]
        hist = _state_at_txn(disk, st, target)
        if hist is None:
            return _emit(
                {"ok": False, "error": f"unknown txn {target}"}, code=4
            )
        st = hist
    if "oid" in req:
        result = proof_for_object(st, req["oid"], req["right"], req["subject"])
    else:
        result = proof_for_path(st, req["path"], req["right"], req["subject"])
    result["at_txn"] = req.get("at_txn", st.committed[-1])
    return _emit(result)


def _state_at_txn(disk, current, target):
    """Rebuild a scratch state containing only transactions <= target."""
    from .model import CatalogState
    from .journal import _install_from_journal, _read_journal

    if target not in current.history and target != "T0":
        return None
    scratch = CatalogState()
    for fname in disk.list_dir("journals"):
        txn_id = fname[: -len(".jsonl")]
        records = _read_journal(disk, txn_id)
        if not any(r["phase"] == "commit" for r in records):
            continue
        if target != "T0" and int(txn_id[1:]) > int(target[1:]):
            continue
        _install_from_journal(scratch, txn_id, records)
    return scratch


def cmd_search(args: argparse.Namespace) -> int:
    req = _load_request(args.request)
    result = schedule_dependence(req)
    return _emit(result.to_json())


def cmd_crashpoints(args: argparse.Namespace) -> int:
    req = _load_request(args.request)
    if "txn_id" not in req or "transaction" not in req:
        return _emit(
            {"ok": False,
             "error": "request needs 'txn_id' and 'transaction'"},
            code=3,
        )
    points = CRASH_POINTS(
        req["txn_id"], len(req["transaction"].get("ops", []))
    )
    return _emit({"crash_points": points})


def cmd_receipt(args: argparse.Namespace) -> int:
    req = _load_request(args.request)
    disk = open_disk(req["root"])
    receipt = read_receipt(disk, req["txn"])
    if receipt is None:
        return _emit({"ok": False, "error": "no receipt"}, code=4)
    return _emit(receipt)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="revokecatalog", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name: str, fn) -> None:
        sp = sub.add_parser(name)
        sp.add_argument("request", help="JSON request file, or - for stdin")
        sp.set_defaults(func=fn)

    add("init", cmd_init)
    add("submit", cmd_submit)
    add("recover", cmd_recover)
    add("access", cmd_access)
    add("audit", cmd_audit)
    add("search", cmd_search)
    add("crashpoints", cmd_crashpoints)
    add("receipt", cmd_receipt)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        return _emit({"ok": False, "error": f"file not found: {exc}"}, code=5)
    except json.JSONDecodeError as exc:
        return _emit({"ok": False, "error": f"bad JSON: {exc}"}, code=5)


if __name__ == "__main__":
    raise SystemExit(main())
