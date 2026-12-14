"""Data contracts for the agent layer."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class ModelDecision(BaseModel):
    """One decision parsed from the model's reply (untrusted input)."""

    action: Literal["propose", "done"]
    adapter: str | None = None
    target: str | None = None
    args: dict[str, Any] = Field(default_factory=dict)
    justification: str | None = None
    summary: str | None = None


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
    # Executed task hashes whose results were already delivered to the model
    # (Phase 6 results feedback). Prevents re-injecting the same observations.
    delivered_hashes: list[str] = Field(default_factory=list)
    # Chat transcript at end of segment (Phase 6 persistence; bounded by the
    # specialist's max_history_messages trim). Re-fed verbatim on --continue.
    transcript: list[dict[str, str]] = Field(default_factory=list)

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


class AnalystFinding(BaseModel):
    """One evidence-grounded vulnerability or exposure finding from read-only triage."""

    title: str
    severity: Literal["critical", "high", "medium", "low", "info"] = "info"
    cwe: str | None = None
    target: str = ""
    evidence_hashes: list[str] = Field(default_factory=list)
    root_cause: str
    remediation_hint: str = ""

    @field_validator("target", "remediation_hint", mode="before")
    @classmethod
    def _none_to_empty_str(cls, value: Any) -> str:
        if value is None:
            return ""
        return str(value)


class AnalysisReport(BaseModel):
    """Structured output of the read-only Vulnerability Analyst specialist."""

    engagement: str
    model: str = ""
    execution_authority: Literal["none"] = "none"
    executions_analyzed: int = 0
    records_analyzed: int = 0
    executive_summary: str
    findings: list[AnalystFinding] = Field(default_factory=list)
    recommended_next_checks: list[str] = Field(default_factory=list)
    prompt_injection_detected: bool = False
    injection_notes: str | None = None
    stripped_unverified_hashes: list[str] = Field(default_factory=list)
    report_sha256: str = ""

    def brief(self) -> str:
        lines = [
            f"engagement          : {self.engagement}",
            "specialist          : analyst (read-only)",
            f"execution_authority : {self.execution_authority}",
            f"model               : {self.model}",
            f"evidence analyzed   : {self.executions_analyzed} execution(s), "
            f"{self.records_analyzed} record(s)",
            f"findings            : {len(self.findings)}",
            f"injection_detected  : {self.prompt_injection_detected}",
        ]
        if self.report_sha256:
            lines.append(f"report_sha256       : {self.report_sha256[:16]}...")
        lines.extend(["", f"Executive Summary:\n{self.executive_summary}"])

        if self.findings:
            lines.append("\nFindings:")
            for idx, f in enumerate(self.findings, start=1):
                cwe_tag = f" [{f.cwe}]" if f.cwe else ""
                cites = ", ".join(f.evidence_hashes) or "none"
                lines.append(
                    f"  {idx}. [{f.severity.upper()}]{cwe_tag} {f.title} "
                    f"(target={f.target or 'n/a'}; evidence={cites})"
                )
                lines.append(f"     Root cause  : {f.root_cause}")
                if f.remediation_hint:
                    lines.append(f"     Remediation : {f.remediation_hint}")

        if self.stripped_unverified_hashes:
            lines.append(
                "\nProvenance Guard (stripped unverified citations): "
                + ", ".join(self.stripped_unverified_hashes)
            )

        if self.recommended_next_checks:
            lines.append("\nRecommended Next Checks (Human Approval Required):")
            for item in self.recommended_next_checks:
                lines.append(f"  - {item}")
        return "\n".join(lines)
