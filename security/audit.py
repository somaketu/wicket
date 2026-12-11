"""Append-only audit chain backed by a JSONL file.

Every gateway event (proposed / approved / rejected / executed / expired) is
appended as one line and committed to the previous entry's hash via the Rust
core (`wicket_scope.audit_chain_hash`). Editing or deleting a historical line
breaks every later link, and `verify()` proves it.

The same file doubles as gateway state storage: `ApprovalGateway` rebuilds
its ticket map by replaying `proposed` events on startup, so approvals
survive process restarts (an operator approves in one terminal, Phase 4
executes in another).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wicket_scope import GENESIS_HASH, audit_chain_hash


class AuditChainError(Exception):
    """Raised when the chain file cannot be written or is structurally broken."""


class AuditChain:
    def __init__(
        self,
        path: str | Path,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        self._seq = self._count_existing()

    # -- writing -----------------------------------------------------------

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        """Append one event; returns the full on-disk record."""
        prev = self.last_hash()
        record = {
            "seq": self._seq + 1,
            "ts": self._clock(),
            "event": event,
        }
        payload = json.dumps(record["event"], sort_keys=True, separators=(",", ":"))
        record["hash"] = audit_chain_hash(prev, payload)
        record["prev"] = prev
        line = json.dumps(record, sort_keys=True, separators=(",", ":"))
        try:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
        except OSError as exc:
            raise AuditChainError(f"cannot append to audit log {self.path}: {exc}") from exc
        self._seq += 1
        return record

    # -- reading -----------------------------------------------------------

    def records(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        out: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise AuditChainError(
                        f"audit log {self.path} line {lineno} is not valid JSON: {exc}"
                    ) from exc
        return out

    def last_hash(self) -> str:
        recs = self.records()
        return recs[-1]["hash"] if recs else GENESIS_HASH

    def _count_existing(self) -> int:
        return len(self.records())

    # -- verification ------------------------------------------------------

    def verify(self) -> tuple[bool, int]:
        """Recompute the whole chain. Returns (ok, first_bad_seq); ok=True
        means every link matches and the log is tamper-free."""
        prev = GENESIS_HASH
        for rec in self.records():
            expected_payload = json.dumps(
                rec.get("event", {}), sort_keys=True, separators=(",", ":")
            )
            try:
                expected = audit_chain_hash(prev, expected_payload)
            except Exception:
                return False, int(rec.get("seq", -1))
            if rec.get("prev") != prev or rec.get("hash") != expected:
                return False, int(rec.get("seq", -1))
            prev = rec["hash"]
        return True, 0
