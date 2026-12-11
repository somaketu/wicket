"""One specialist agent: model proposes, gateway disposes, model adapts."""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Sequence
from typing import Protocol

from pydantic import ValidationError

from agents.prompting import build_system_prompt
from agents.schemas import ModelDecision, StepOutcome
from core.model_interface import extract_json_object
from security.gateway import ApprovalGateway
from security.schemas import ToolRequest

LOGGER = logging.getLogger(__name__)


class ChatModel(Protocol):
    """Anything that can answer chat messages (ModelInterface conforms)."""

    def chat(
        self, messages: Sequence[dict[str, str]], *, num_predict: int | None = None
    ) -> Awaitable:  # pragma: no cover - protocol only
        ...


REPAIR_INSTRUCTION = (
    "Your last reply was not a valid decision: {error}\n"
    "Reply again with EXACTLY one JSON object per the decision contract. "
    "No prose, no code fences."
)

FEEDBACK_QUEUED = (
    "GATEWAY VERDICT: QUEUED for human approval.\n"
    "task_hash: {task_hash}\n"
    "risk: {risk}\n"
    "The human operator may approve or reject it; you will not see execution "
    "results. Move to the NEXT distinct step toward the goal or reply with action=done."
)

FEEDBACK_ALREADY_QUEUED = (
    "GATEWAY NOTICE: IDENTICAL PROPOSAL ALREADY QUEUED (task_hash={task_hash}).\n"
    "Do NOT repeat the same adapter/target/args. Either propose a DIFFERENT tool/target/args "
    "or reply with action=done."
)

FEEDBACK_REFUSED = (
    "GATEWAY VERDICT: REFUSED at stage '{stage}'.\n"
    "reasons:\n{reasons}\n"
    "Adapt: choose a different tool, target, or arguments. "
    "Do not repeat an identical refused proposal."
)

FEEDBACK_DUPLICATE_CLOSED = (
    "GATEWAY VERDICT: REFUSED as DUPLICATE -- {detail}.\n"
    "The identical request is already recorded and its ticket is closed. "
    "Re-proposing it can never re-queue or re-run it. Propose a DIFFERENT "
    "tool/target/args or reply with action=done."
)

FEEDBACK_INVALID = (
    "PROPOSAL REJECTED before the gateway: {error}\n"
    "Fix the decision and reply again."
)


class SpecialistAgent:
    """Stateful one-specialist loop over the injected chat model."""

    def __init__(
        self,
        specialist: str,
        goal: str,
        engagement: str,
        gateway: ApprovalGateway,
        model: ChatModel,
        *,
        num_predict: int = 512,
        max_raw_chars: int = 2000,
        max_history_messages: int = 24,
        history: Sequence[dict[str, str]] | None = None,
    ) -> None:
        self.specialist = specialist
        self.goal = goal
        self.engagement = engagement
        self.gateway = gateway
        self.model = model
        self.num_predict = num_predict
        self.max_raw_chars = max_raw_chars
        self.max_history_messages = max_history_messages
        self._system = build_system_prompt(specialist)
        if history:
            # Resumed session (Phase 6): trust only role/content pairs and
            # always re-pin our own system prompt at the front.
            self._history: list[dict[str, str]] = [
                {"role": "system", "content": self._system}
            ] + [
                {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
                for m in history
                if m.get("role") != "system"
            ]
        else:
            self._history = [
                {"role": "system", "content": self._system},
                {
                    "role": "user",
                    "content": f"GOAL: {goal}\nEngagement: {engagement}\n"
                    "Propose your first step.",
                },
            ]
        self._step_no = 0

    def inject(self, text: str) -> None:
        """Append a trusted operator/gateway message without breaking user/assistant turns."""
        if self._history and self._history[-1]["role"] == "user":
            self._history[-1] = {
                "role": "user",
                "content": f"{self._history[-1]['content']}\n\n{text}",
            }
            return
        self._append_message("user", text)

    async def step(self) -> StepOutcome:
        self._step_no += 1
        answer = await self.model.chat(self._history, num_predict=self.num_predict)
        raw = answer.answer
        self._append_message("assistant", raw)

        # 1. Parse the decision (repairable failure, not fatal).
        try:
            decision = self._parse(raw)
        except ValueError as exc:
            err_msg = str(exc)[:400]
            self.gateway.record_agent_rejection(
                specialist=self.specialist,
                engagement=self.engagement,
                stage="parse",
                error=err_msg,
                raw_excerpt=raw,
            )
            self._feedback(REPAIR_INSTRUCTION.format(error=err_msg))
            return StepOutcome(
                step=self._step_no,
                raw_answer=raw[: self.max_raw_chars],
                error=f"unparseable decision: {exc}",
            )

        # 2. Done?
        if decision.action == "done":
            return StepOutcome(
                step=self._step_no,
                raw_answer=raw[: self.max_raw_chars],
                decision=decision,
            )

        # 3. Propose: build the ToolRequest (invalid = feedback, not crash).
        try:
            request = ToolRequest(
                adapter=decision.adapter or "",
                target=decision.target or "",
                args=decision.args,
                justification=decision.justification or "",
                engagement=self.engagement,
            )
        except ValidationError as exc:
            msg = _first_error(exc)
            self.gateway.record_agent_rejection(
                specialist=self.specialist,
                engagement=self.engagement,
                stage="request_schema",
                error=msg,
                raw_excerpt=raw,
            )
            self._feedback(FEEDBACK_INVALID.format(error=msg))
            return StepOutcome(
                step=self._step_no,
                raw_answer=raw[: self.max_raw_chars],
                decision=decision,
                error=f"invalid proposal: {msg}",
            )

        # 4. The gateway dedupes by canonical task hash (ISSUE-024): an
        # identical request is flagged, a closed ticket can never be reset.
        verdict = self.gateway.submit(request)
        if verdict.allowed:
            t = verdict.ticket
            if verdict.duplicate:
                self._feedback(FEEDBACK_ALREADY_QUEUED.format(task_hash=t.task_hash))
            else:
                self._feedback(
                    FEEDBACK_QUEUED.format(task_hash=t.task_hash, risk=t.risk.level.value)
                )
            return StepOutcome(
                step=self._step_no,
                raw_answer=raw[: self.max_raw_chars],
                decision=decision,
                verdict_allowed=True,
                verdict_stage="queued",
                ticket_hash=t.task_hash,
                risk=t.risk.level.value,
            )

        if verdict.stage == "duplicate":
            self._feedback(
                FEEDBACK_DUPLICATE_CLOSED.format(detail="; ".join(verdict.reasons))
            )
            return StepOutcome(
                step=self._step_no,
                raw_answer=raw[: self.max_raw_chars],
                decision=decision,
                verdict_allowed=False,
                verdict_stage="duplicate",
                refusal_reasons=verdict.reasons,
            )

        reasons = "\n".join(f"  - {r}" for r in verdict.reasons)
        self._feedback(FEEDBACK_REFUSED.format(stage=verdict.stage, reasons=reasons))
        return StepOutcome(
            step=self._step_no,
            raw_answer=raw[: self.max_raw_chars],
            decision=decision,
            verdict_allowed=False,
            verdict_stage=verdict.stage,
            refusal_reasons=verdict.reasons,
        )

    @property
    def history(self) -> list[dict[str, str]]:
        """Read-only view for debugging/tests."""
        return list(self._history)

    def _parse(self, raw: str) -> ModelDecision:
        blob = extract_json_object(raw)
        data = json.loads(blob, strict=False)
        return ModelDecision.model_validate(data)

    def _feedback(self, text: str) -> None:
        self._append_message("user", text)

    def _append_message(self, role: str, content: str) -> None:
        self._history.append({"role": role, "content": content})
        if len(self._history) > self.max_history_messages:
            # Always keep [system, initial goal] pinned at the front for 8K context safety.
            keep_tail = self.max_history_messages - 2
            self._history = self._history[:2] + self._history[-keep_tail:]


def _first_error(exc: ValidationError) -> str:
    e = exc.errors()[0]
    loc = ".".join(str(p) for p in e["loc"]) or "<root>"
    return f"{loc}: {e['msg']}"
