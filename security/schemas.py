"""Typed data contracts for the approval gateway.

Every field here is part of the approval binding: the canonical task hash
covers (adapter, target, args, risk), so changing ANY of them invalidates a
previously granted approval (spec section 3).
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    def allows(self, other: RiskLevel) -> bool:
        """True if `other` is at or below this level (policy ceiling)."""
        order = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH]
        return order.index(other) <= order.index(self)


class TicketState(str, Enum):
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    EXECUTED = "executed"


class ToolRequest(BaseModel):
    """A proposed tool execution, emitted by a specialist agent (untrusted).

    `justification` is mandatory: an operator staring at an approval prompt
    needs to know WHY the model wants this (approval-fatigue mitigation,
    ARCHITECTURE.md risk A1).
    """

    adapter: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_-]*$")
    target: str = Field(min_length=1, max_length=253)
    args: dict[str, Any] = Field(default_factory=dict)
    justification: str = Field(min_length=1)
    engagement: str = Field(min_length=1, max_length=128)
    proposed_by: str = Field(default="model")

    @field_validator("adapter")
    @classmethod
    def _reject_shell_adapter(cls, v: str) -> str:
        if v in {"shell", "sh", "bash", "cmd", "powershell", "exec"}:
            raise ValueError(
                f"adapter {v!r} is forbidden: the model never requests shell execution"
            )
        return v

    def summary(self) -> str:
        return f"{self.adapter} {self.target} {self.args!r}"


class RiskAssessment(BaseModel):
    """Output of the deterministic risk classifier (security/risk.py)."""

    level: RiskLevel
    reasons: list[str] = Field(default_factory=list)


class ApprovalTicket(BaseModel):
    """State of one proposed execution, keyed by its canonical task hash."""

    task_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    request: ToolRequest
    risk: RiskAssessment
    state: TicketState = TicketState.AWAITING_APPROVAL
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    decided_at: datetime | None = None
    decided_by: str | None = None
    rejection_reason: str | None = None

    def decision(self) -> str:
        return f"{self.state.value}:{self.task_hash[:12]}"


class GatewayVerdict(BaseModel):
    """Result of submitting a proposal to the gateway."""

    allowed: bool
    stage: str  # "scope" | "risk" | "policy" | "queued" | "duplicate"
    reasons: list[str] = Field(default_factory=list)
    ticket: ApprovalTicket | None = None
    # True when this exact request was already queued (same task_hash); the
    # ticket is returned but no new "proposed" event is written (ISSUE-024).
    duplicate: bool = False
