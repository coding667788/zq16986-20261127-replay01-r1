"""Write-ahead journaling, crash injection, replay and idempotent recovery.

Record phases per transaction file ``journals/<txn>.jsonl``::

    intent      the request and generated txn id
    write:<n>   one durable object write (echoed with generated ids)
    commit      commit marker - before this point the txn is not visible
    install     state-machine installation marker
    snapshot    snapshot durable marker
    receipt     caller-visible receipt (may lag behind an installed commit)

A crash may be injected immediately before any of those durable steps.  On
restart :func:`recover` replays whatever journal content exists; a transaction
that never reached ``commit`` is discarded, everything at or past it is
reinstalled (idempotently) and its missing markers are rewritten.
"""

from __future__ import annotations

from typing import Any, Optional

from .disk import CrashInjected, Disk
from .engine import CatalogError, apply_op, apply_transaction
from .model import CatalogState

SNAPSHOT_PATH = "state/snapshot.json"

# Phase order; CRASH_POINTS lists every injectable point for a given txn.
PHASES = ["intent", "write", "commit", "install", "snapshot", "receipt"]


def CRASH_POINTS(txn_id: str, write_count: int) -> list[str]:
    points = [f"{txn_id}:intent"]
    points.extend(f"{txn_id}:write:{i}" for i in range(write_count))
    points.extend(
        [f"{txn_id}:commit", f"{txn_id}:install", f"{txn_id}:snapshot",
         f"{txn_id}:receipt"]
    )
    return points


def open_disk(root: str, crash_at: Optional[str] = None) -> Disk:
    return Disk(root, crash_at=crash_at)


# ---------------------------------------------------------------------------
# Snapshot helpers
# ---------------------------------------------------------------------------

def save_snapshot(disk: Disk, st: CatalogState, point: Optional[str] = None) -> None:
    disk.write(SNAPSHOT_PATH, st.to_json(), point=point)


def load_state(disk: Disk) -> CatalogState:
    if disk.exists(SNAPSHOT_PATH):
        return CatalogState.from_json(disk.read(SNAPSHOT_PATH))
    return CatalogState()


def _journal_path(txn_id: str) -> str:
    return f"journals/{txn_id}.jsonl"


def _receipt_path(txn_id: str) -> str:
    return f"receipts/{txn_id}.json"


def _read_journal(disk: Disk, txn_id: str) -> list[dict[str, Any]]:
    return disk.read_lines(_journal_path(txn_id))


# ---------------------------------------------------------------------------
# Submission
# ---------------------------------------------------------------------------

def _normalise_tx(tx: dict[str, Any], st: CatalogState) -> tuple[str, dict[str, Any]]:
    """Resolve txn id; validate against current state before journaling."""
    txn_id = tx.get("id")
    if not txn_id:
        txn_id = f"T{st.next_tx}"
        st.next_tx += 1
    else:
        # Keep the numeric counter ahead of any externally supplied ids.
        if txn_id.startswith("T") and txn_id[1:].isdigit():
            st.next_tx = max(st.next_tx, int(txn_id[1:]) + 1)
    if txn_id in st.history:
        raise CatalogError(f"transaction already applied: {txn_id}")
    return txn_id, {"id": txn_id, "ops": list(tx.get("ops", []))}


def submit_transaction(
    disk: Disk, st: CatalogState, tx: dict[str, Any]
) -> dict[str, Any]:
    """Journal, install and acknowledge one transaction.

    Raises :class:`CrashInjected` at the configured point.  The caller keeps
    ``st``; on crash it must discard it and call :func:`recover`, because some
    durable state may already exist while the in-memory copy did not advance.
    """
    txn_id, norm = _normalise_tx(tx, st)
    jpath = _journal_path(txn_id)

    # 1. intent
    disk.append(
        jpath, {"phase": "intent", "txn": norm}, point=f"{txn_id}:intent"
    )

    # 2. validate + precompute echoes in an isolated scratch so nothing is
    #    journaled that the state machine cannot install.
    scratch = st.clone()
    echoes: list[dict[str, Any]] = []
    for i, op in enumerate(norm["ops"]):
        echo = apply_op(scratch, op, txn_id)
        disk.append(
            jpath,
            {"phase": "write", "index": i, "op": echo},
            point=f"{txn_id}:write:{i}",
        )
        echoes.append(echo)

    # 3. commit marker: durability point of no return.  The ``committed``
    #    record is appended durably first; the crash point is checked only
    #    *after* it is on disk, so a power loss at the commit step still leaves
    #    a recoverable transaction while a loss before this append discards it.
    disk.append(jpath, {"phase": "committed", "ops": echoes})
    disk._maybe_crash(f"{txn_id}:commit")
    disk.append(jpath, {"phase": "commit", "ops": echoes})

    # 4. install into the live state (single in-memory swap).
    disk.append(jpath, {"phase": "install"}, point=f"{txn_id}:install")
    st.replace_from(scratch)
    st.history[txn_id] = echoes
    st.committed.append(txn_id)

    # 5. snapshot.  Revocation monotonicity lives in the snapshot itself:
    #    revoked approvals are never un-revoked, so replaying later cannot
    #    resurrect a handle killed here.
    save_snapshot(disk, st, point=f"{txn_id}:snapshot")
    disk.append(jpath, {"phase": "snapshot"})

    # 6. receipt - publication and acknowledgement can be separated by a crash.
    receipt = {
        "txn": txn_id,
        "status": "committed",
        "ops": echoes,
        "state_hash": st.hash(),
        "last_txn": st.committed[-1],
    }
    disk.write(_receipt_path(txn_id), receipt, point=f"{txn_id}:receipt")
    disk.append(jpath, {"phase": "receipt"})
    return receipt


# ---------------------------------------------------------------------------
# Recovery / replay
# ---------------------------------------------------------------------------

def _install_from_journal(st: CatalogState, txn_id: str, records: list[dict[str, Any]]) -> None:
    """Idempotently install one committed journal into ``st``."""
    if txn_id in st.history:
        return
    commit = next(
        r for r in records if r["phase"] in ("commit", "committed")
    )
    ops = [r["op"] for r in records if r["phase"] == "write"]
    # The commit record carries the authoritative echoed op list.
    if commit.get("ops"):
        ops = commit["ops"]
    apply_transaction(st, {"id": txn_id, "ops": ops}, txn_id)


def recover(disk: Disk) -> tuple[CatalogState, dict[str, Any]]:
    """Replay the journal directory and rebuild the durable state.

    Returns the rebuilt state and a report describing what was replayed,
    discarded and acknowledged.  Safe to call repeatedly.
    """
    st = load_state(disk)
    report: dict[str, Any] = {
        "replayed": [],
        "discarded": [],
        "receipts_rebuilt": [],
        "already_installed": [],
    }

    journal_files = sorted(
        n for n in disk.list_dir("journals") if n.endswith(".jsonl")
    )
    for fname in journal_files:
        txn_id = fname[: -len(".jsonl")]
        records = disk.read_lines(f"journals/{fname}")
        phases = {r["phase"] for r in records}

        if not ({"commit", "committed"} & phases):
            # Never reached the durability point: the intent/partial writes
            # are abandoned.  The txn id is burned so a retry cannot reuse it.
            report["discarded"].append(txn_id)
            if txn_id.startswith("T") and txn_id[1:].isdigit():
                st.next_tx = max(st.next_tx, int(txn_id[1:]) + 1)
            continue

        was_installed = txn_id in st.history
        if not was_installed:
            _install_from_journal(st, txn_id, records)
            report["replayed"].append(txn_id)
        else:
            report["already_installed"].append(txn_id)

        # Rewrite any markers missing because of a power loss.
        if "install" not in phases:
            disk.append(f"journals/{fname}", {"phase": "install"})
        if "snapshot" not in phases or not disk.exists(SNAPSHOT_PATH):
            save_snapshot(disk, st)
            disk.append(f"journals/{fname}", {"phase": "snapshot"})
        if "receipt" not in phases or not disk.exists(_receipt_path(txn_id)):
            receipt = {
                "txn": txn_id,
                "status": "committed",
                "ops": st.history[txn_id],
                "state_hash": st.hash(),
                "last_txn": st.committed[-1],
                "rebuilt": True,
            }
            disk.write(_receipt_path(txn_id), receipt)
            disk.append(f"journals/{fname}", {"phase": "receipt"})
            report["receipts_rebuilt"].append(txn_id)

    # Persist the converged snapshot even when every journal was already done.
    save_snapshot(disk, st)
    return st, report


def read_receipt(disk: Disk, txn_id: str) -> Optional[dict[str, Any]]:
    path = _receipt_path(txn_id)
    return disk.read(path) if disk.exists(path) else None
