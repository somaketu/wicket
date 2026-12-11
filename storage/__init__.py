"""WICKET persistence layer (Phase 5): SQLite via stdlib, no ORM.

The schema is small and explicit; the single-writer discipline and WAL mode
from ARCHITECTURE.md risk R9 are enforced here (one connection per process,
WAL enabled at open time). Adapters stay storage-agnostic - persistence
happens at the CLI/orchestrator level when an ExecutionResult lands.
"""

from storage.db import StorageError, WicketStore

__all__ = ["StorageError", "WicketStore"]
