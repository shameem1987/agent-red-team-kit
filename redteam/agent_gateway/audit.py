"""Tamper-evident audit log: every record includes the hash of the previous one (hash chain).
Editing, deleting or reordering any past record breaks verification from that point on.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Callable

GENESIS = "0" * 64


def _digest(prev: str, record: dict) -> str:
    body = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev + body).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None = None, clock: Callable[[], float] = time.time) -> None:
        self.path = Path(path) if path else None
        self.clock = clock
        self.records: list[dict] = []
        self._prev = GENESIS
        if self.path and self.path.exists():           # resume an existing chain
            for line in self.path.read_text().splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self.records.append(rec)
                    self._prev = rec["hash"]

    def append(self, **fields) -> dict:
        record = {"ts": round(self.clock(), 3), **fields, "prev": self._prev}
        record["hash"] = _digest(self._prev, {k: v for k, v in record.items() if k != "hash"})
        self._prev = record["hash"]
        self.records.append(record)
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a") as f:
                f.write(json.dumps(record, sort_keys=True, default=str) + "\n")
        return record

    def verify(self) -> tuple[bool, int | None]:
        return verify_records(self.records)


def verify_records(records: list[dict]) -> tuple[bool, int | None]:
    """Return (ok, index_of_first_bad_record)."""
    prev = GENESIS
    for i, rec in enumerate(records):
        body = {k: v for k, v in rec.items() if k != "hash"}
        if rec.get("prev") != prev or rec.get("hash") != _digest(prev, body):
            return False, i
        prev = rec["hash"]
    return True, None


def verify_file(path: str | Path) -> tuple[bool, int | None]:
    lines = [l for l in Path(path).read_text().splitlines() if l.strip()]
    return verify_records([json.loads(l) for l in lines])
