"""Shared unittest helpers: fresh temp catalogs and crash-run helpers."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

from revokecatalog.disk import CrashInjected, Disk
from revokecatalog.journal import (
    CRASH_POINTS,
    load_state,
    recover,
    save_snapshot,
    submit_transaction,
)
from revokecatalog.model import CatalogState


class CatalogTempCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="revcat-")
        self.root = os.path.join(self.tmp, "disk")
        os.makedirs(self.root, exist_ok=True)
        self.disk = Disk(self.root)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fresh_state(self) -> CatalogState:
        return CatalogState()

    def save(self, st: CatalogState) -> None:
        save_snapshot(self.disk, st)

    def load(self) -> CatalogState:
        return load_state(self.disk)

    def submit_ok(self, st: CatalogState, txn: dict) -> dict:
        return submit_transaction(self.disk, st, txn)

    def submit_expect_crash(
        self, txn: dict, point: str
    ) -> tuple[CatalogState, dict | None]:
        """Run a submission with a crash point; return recovered state + receipt."""
        disk = Disk(self.root, crash_at=point)
        st = load_state(disk)
        receipt = None
        try:
            receipt = submit_transaction(disk, st, txn)
        except CrashInjected:
            pass
        else:  # pragma: no cover - crash point must always fire in these tests
            self.fail(f"crash point {point} did not fire")
        recovered, _ = recover(Disk(self.root))
        if disk.exists(f"receipts/{txn['id']}.json"):
            receipt = disk.read(f"receipts/{txn['id']}.json")
        return recovered, receipt

    def all_crash_points(self, txn: dict) -> list[str]:
        return CRASH_POINTS(txn["id"], len(txn["ops"]))

    def journal_records(self, txn_id: str) -> list[dict]:
        return self.disk.read_lines(f"journals/{txn_id}.jsonl")

    def write_request_file(self, name: str, payload: dict) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        return path
