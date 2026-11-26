"""Temporary on-disk model with deterministic crash-point injection.

The disk layout under the catalog root is::

    state/
      snapshot.json        latest durable snapshot
    journals/
      <txn>.jsonl          write-ahead records, one JSON object per line
    receipts/
      <txn>.json           durable commit receipt

Writes go through :meth:`Disk.write` / :meth:`Disk.append`, each of which is
atomic (temp file + os.replace).  A configured crash point raises
:class:`CrashInjected` *before* the matching durable write happens, modelling
a power loss at that exact step.
"""

from __future__ import annotations

import json
import os
from typing import Any, Optional


class CrashInjected(Exception):
    """Raised when the configured crash point is reached."""

    def __init__(self, point: str):
        super().__init__(f"injected crash at {point}")
        self.point = point


class Disk:
    def __init__(self, root: str, crash_at: Optional[str] = None) -> None:
        self.root = os.path.abspath(root)
        self.crash_at = crash_at
        os.makedirs(os.path.join(self.root, "state"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "journals"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "receipts"), exist_ok=True)

    # ------------------------------------------------------------- primitives
    def _maybe_crash(self, point: str) -> None:
        if self.crash_at == point:
            raise CrashInjected(point)

    def path(self, *parts: str) -> str:
        return os.path.join(self.root, *parts)

    def write(self, rel_path: str, payload: Any, point: Optional[str] = None) -> None:
        """Atomic whole-file JSON write."""
        if point:
            self._maybe_crash(point)
        full = self.path(rel_path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        tmp = full + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, sort_keys=True, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, full)

    def append(self, rel_path: str, record: Any, point: Optional[str] = None) -> None:
        """Atomically append one JSON line (read whole file + replace)."""
        if point:
            self._maybe_crash(point)
        full = self.path(rel_path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        lines: list[str] = []
        if os.path.exists(full):
            with open(full, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
        lines.append(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        tmp = full + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.writelines(lines)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, full)

    def read(self, rel_path: str) -> Any:
        with open(self.path(rel_path), "r", encoding="utf-8") as fh:
            return json.load(fh)

    def read_lines(self, rel_path: str) -> list[Any]:
        full = self.path(rel_path)
        if not os.path.exists(full):
            return []
        out = []
        with open(full, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def exists(self, rel_path: str) -> bool:
        return os.path.exists(self.path(rel_path))

    def remove(self, rel_path: str) -> None:
        full = self.path(rel_path)
        if os.path.exists(full):
            os.remove(full)

    def list_dir(self, rel_dir: str) -> list[str]:
        full = self.path(rel_dir)
        if not os.path.isdir(full):
            return []
        return sorted(os.listdir(full))
