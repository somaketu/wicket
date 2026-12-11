"""WICKET tool integrations (Phase 3): sandboxed subprocess adapters.

Every adapter sits BEHIND `ApprovalGateway.verify_for_execution()`:
- typed Pydantic arguments compiled to explicit `argv` lists (`shell=False`);
- hard wall-clock timeouts and streaming stdout/stderr byte caps;
- structured JSON normalization (including the Go `nmapnorm` bridge);
- single-use ticket sealing via `gateway.mark_executed()`.
"""

from integrations.base import (
    AdapterBinaryNotFound,
    AdapterError,
    AdapterExecutionError,
    AdapterValidationError,
    BaseAdapter,
)
from integrations.registry import get_adapter, list_adapters
from integrations.schemas import ExecutionResult, NormalizedRecord

__all__ = [
    "AdapterBinaryNotFound",
    "AdapterError",
    "AdapterExecutionError",
    "AdapterValidationError",
    "BaseAdapter",
    "ExecutionResult",
    "NormalizedRecord",
    "get_adapter",
    "list_adapters",
]
