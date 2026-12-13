"""Append-only audit chain backed by a JSONL file + external sequence checkpoint.

Every gateway event (proposed / approved / rejected / executed / expired) is
appended as one line and committed to the previous entry's hash via the Rust
core (`wicket_scope.audit_chain_hash`). Editing or deleting a historical line
breaks every later link, and `verify()` proves it.

To detect tail truncation (deleting the last N lines or emptying the log so
the remaining prefix still hashes cleanly), `AuditChain` maintains an atomic
external high-water checkpoint (`<path>.checkpoint` by default) recording the
highest committed `(seq, head_hash)`, and `verify(min_seq=...)` checks both
contiguous sequence numbering and the high-water mark.

The same file doubles as gateway state storage: `ApprovalGateway` rebuilds
its ticket map by replaying `proposed` events on startup, so approvals
survive process restarts (an operator approves in one terminal, Phase 4
executes in another).
"""

from __future__ import annotations

import json
import os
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
        checkpoint_path: str | Path | None = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.checkpoint_path = (
            Path(checkpoint_path)
            if checkpoint_path is not None
            else Path(f"{self.path}.checkpoint")
        )
        self._clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        self._seq = self._count_existing()

    # -- checkpoint --------------------------------------------------------

    def read_checkpoint(self) -> tuple[int, str] | None:
        """Return (seq, head_hash) from the external checkpoint file, if present."""
        if not self.checkpoint_path.is_file():
            return None
        try:
            data = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
            return int(data["seq"]), str(data["head_hash"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise AuditChainError(
                f"corrupt audit checkpoint {self.checkpoint_path}: {exc}"
            ) from exc

    def _write_checkpoint(self, seq: int, head_hash: str) -> None:
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = Path(f"{self.checkpoint_path}.tmp.{os.getpid()}")
        payload = json.dumps(
            {"seq": seq, "head_hash": head_hash},
            sort_keys=True,
            separators=(",", ":"),
        )
        try:
            tmp.write_text(payload + "\n", encoding="utf-8")
            os.replace(tmp, self.checkpoint_path)
        except OSError as exc:
            raise AuditChainError(
                f"cannot write audit checkpoint {self.checkpoint_path}: {exc}"
            ) from exc

    # -- writing -----------------------------------------------------------

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        """Append one event; returns the full on-disk record.

        Fails closed with `AuditChainError` if the existing log is tampered or
        truncated relative to its external checkpoint, so a truncate-and-reforge
        sequence cannot overwrite the high-water checkpoint.
        """
        ok, bad_seq = self.verify()
        if not ok:
            raise AuditChainError(
                f"refusing to append to tampered/truncated audit log {self.path} "
                f"(bad seq {bad_seq})"
            )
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
        self._write_checkpoint(self._seq, record["hash"])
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

    def verify(self, *, min_seq: int | None = None) -> tuple[bool, int]:
        """Recompute the whole chain and enforce sequence / checkpoint sentinels.

        Returns `(ok, first_bad_seq)`; `ok=True` means every link matches,
        sequence numbers are contiguous from 1, and no tail truncation occurred
        relative to the external checkpoint or `min_seq`.
        """
        recs = self.records()
        prev = GENESIS_HASH
        for idx, rec in enumerate(recs, start=1):
            if rec.get("seq") != idx:
                return False, idx
            expected_payload = json.dumps(
                rec.get("event", {}), sort_keys=True, separators=(",", ":")
            )
            try:
                expected = audit_chain_hash(prev, expected_payload)
            except Exception:
                return False, idx
            if rec.get("prev") != prev or rec.get("hash") != expected:
                return False, idx
            prev = rec["hash"]

        ckpt = self.read_checkpoint()
        ckpt_seq = ckpt[0] if ckpt is not None else 0
        required_seq = max(ckpt_seq, min_seq or 0)
        if len(recs) < required_seq:
            return False, len(recs) + 1
        if ckpt is not None and ckpt_seq > 0 and recs[ckpt_seq - 1].get("hash") != ckpt[1]:
            return False, ckpt_seq
        return True, 0
