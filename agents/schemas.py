"""Data contracts for the agent layer."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ModelDecision(BaseModel):
    """One decision parsed from the model's reply (untrusted input)."""

    action: Literal["propose", "done"]
    adapter: str | None = None
    target: str | None = None
    args: dict[str, Any] = Field(default_factory=dict)
    justification: str | None = None
    summary: str | None = None
    # Executed task hashes whose results were already delivered to the model
    # (Phase 6 results feedback). Prevents re-injecting the same observations.
    delivered_hashes: list[str] = Field(default_factory=list)
    # Chat transcript at end of segment (Phase 6 persistence; bounded by the
    # specialist's max_history_messages trim). Re-fed verbatim on --continue.
    transcript: list[dict[str, str]] = Field(default_factory=list)


class StepOutcome(BaseModel):
    """Trusted result of one specialist step."""

    step: int
    raw_answer: str = ""
    decision: ModelDecision | None = None
    verdict_allowed: bool | None = None
    verdict_stage: str | None = None  # "queued" | "scope" | "policy"
    refusal_reasons: list[str] = Field(default_factory=list)
    ticket_hash: str | None = None
    risk: str | None = None
    error: str | None = None

    @property
    def queued(self) -> bool:
        return bool(self.verdict_allowed) and self.verdict_stage == "queued"


class AgentSession(BaseModel):
    """Full record of one orchestrated engagement."""

    engagement: str
    specialist: str
    goal: str
    status: str = "error"
    steps: list[StepOutcome] = Field(default_factory=list)
    summary: str | None = None

    def queued_hashes(self) -> list[str]:
        seen = dict.fromkeys(
            s.ticket_hash for s in self.steps if s.queued and s.ticket_hash
        )
        return list(seen)

    def refusals(self) -> int:
        return sum(1 for s in self.steps if s.verdict_allowed is False)

    def brief(self) -> str:
        lines = [
            f"engagement : {self.engagement}",
            f"specialist : {self.specialist}",
            f"status     : {self.status}",
            f"steps      : {len(self.steps)} "
            f"(queued={len(self.queued_hashes())}, refused={self.refusals()})",
        ]
        if self.summary:
            lines.append(f"summary    : {self.summary}")
        return "\n".join(lines)
