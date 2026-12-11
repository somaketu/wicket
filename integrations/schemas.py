"""Unified data contracts emitted by all WICKET tool adapters."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class NormalizedRecord(BaseModel):
    """Unified finding record consumed by storage, planner, and reports."""

    adapter: str
    target: str
    record_type: str  # "host_ports" | "subdomain" | "dns" | "http_service" | "finding" | "url"
    data: dict[str, Any] = Field(default_factory=dict)


class ExecutionResult(BaseModel):
    """Complete result envelope returned by `BaseAdapter.execute()`."""

    task_hash: str
    adapter: str
    target: str
    argv: list[str]
    exit_code: int
    duration_s: float
    raw_sha256: str
    truncated: bool = False
    records: list[NormalizedRecord] = Field(default_factory=list)
    raw_excerpt: str = ""
    stderr_excerpt: str = ""
