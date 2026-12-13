"""One specialist agent: model proposes, gateway disposes, model adapts."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Awaitable, Sequence
from typing import Protocol

from pydantic import ValidationError

from agents.prompting import build_system_prompt
from agents.schemas import ModelDecision, StepOutcome
from core.model_interface import extract_json_object
from integrations.base import AdapterError
from integrations.registry import get_adapter
from security.gateway import ApprovalGateway
from security.schemas import ToolRequest

LOGGER = logging.getLogger(__name__)

_THINK_RE = re.compile(r"<think>.*?</think>", flags=re.DOTALL | re.IGNORECASE)
_MIN_TRIMMED_HISTORY = 3  # keep [system, initial_goal, latest_turn] pinned


class ChatModel(Protocol):
    """Anything that can answer chat messages (ModelInterface conforms)."""

    def chat(
        self, messages: Sequence[dict[str, str]], *, num_predict: int | None = None
    ) -> Awaitable:  # pragma: no cover - protocol only
        ...


REPAIR_INSTRUCTION = (
    "Your last reply was not a valid decision: {error}\n"
    "Reply again with EXACTLY one concrete JSON decision object (never a JSON Schema). "
    "No prose, no code fences. Example:\n"
    '{{"action":"propose","adapter":"dnsx","target":"lab01.example.local",'
    '"args":{{"threads":25,"type":"A"}},"justification":"Resolve A records for target."}}'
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
    "Fix the invalid or missing fields (every propose decision requires a valid adapter, "
    "non-empty target hostname/IP, schema-valid args, and justification), or reply with "
    '{{"action": "done", "summary": "..."}} if you are finished.'
)


def _compact_assistant_turn(raw: str, max_chars: int = 1200) -> str:
    """Strip verbose <think> scratchpads before storing in chat history."""
    cleaned = _THINK_RE.sub("", raw).strip()
    if not cleaned:
        cleaned = raw.strip()
    return cleaned[:max_chars]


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
        max_history_chars: int = 12_000,
        history: Sequence[dict[str, str]] | None = None,
        start_step: int = 0,
    ) -> None:
        self.specialist = specialist
        self.goal = goal
        self.engagement = engagement
        self.gateway = gateway
        self.model = model
        self.num_predict = num_predict
        self.max_raw_chars = max_raw_chars
        self.max_history_messages = max_history_messages
        self.max_history_chars = max_history_chars
        self._system = build_system_prompt(specialist)
        if history:
            # Resumed session (Phase 6): trust only role/content pairs,
            # compact assistant turns, and always re-pin our system prompt.
            restored: list[dict[str, str]] = []
            for m in history:
                role = str(m.get("role", "user"))
                if role == "system":
                    continue
                content = str(m.get("content", ""))
                if role == "assistant":
                    content = _compact_assistant_turn(content)
                restored.append({"role": role, "content": content})
            self._history = [{"role": "system", "content": self._system}, *restored]
            self._trim_history()
        else:
            self._history = [
                {"role": "system", "content": self._system},
                {
                    "role": "user",
                    "content": f"GOAL: {goal}\nEngagement: {engagement}\n"
                    "Propose your first step.",
                },
            ]
        self._step_no = start_step

    def inject(self, text: str) -> None:
        """Append a trusted operator/gateway message without breaking user/assistant turns."""
        if self._history and self._history[-1]["role"] == "user":
            self._history[-1] = {
                "role": "user",
                "content": f"{self._history[-1]['content']}\n\n{text}",
            }
            self._trim_history()
            return
        self._append_message("user", text)

    async def step(self) -> StepOutcome:
        self._step_no += 1
        answer = await self.model.chat(self._history, num_predict=self.num_predict)
        raw = answer.answer
        self._append_message("assistant", _compact_assistant_turn(raw))

        # 1. Parse the decision (repairable failure, not fatal).
        try:
            decision = self._parse(raw)
        except ValueError as exc:
            err_msg = str(exc)[:400]
            return self._reject_pre_gateway(
                stage="parse",
                error=err_msg,
                raw=raw,
                feedback=REPAIR_INSTRUCTION.format(error=err_msg),
                err_prefix="unparseable decision",
            )

        # 2. Done?
        if decision.action == "done":
            return StepOutcome(
                step=self._step_no,
                raw_answer=raw[: self.max_raw_chars],
                decision=decision,
            )

        # 3. Validate ToolRequest and closed adapter args_schema before gateway.
        validated = self._validate_proposal(decision, raw)
        if isinstance(validated, StepOutcome):
            return validated

        # 4. The gateway dedupes by canonical task hash (ISSUE-024): an
        # identical request is flagged, a closed ticket can never be reset.
        verdict = self.gateway.submit(validated)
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

    def _reject_pre_gateway(
        self,
        *,
        stage: str,
        error: str,
        raw: str,
        decision: ModelDecision | None = None,
        feedback: str | None = None,
        err_prefix: str = "invalid proposal",
    ) -> StepOutcome:
        self.gateway.record_agent_rejection(
            specialist=self.specialist,
            engagement=self.engagement,
            stage=stage,
            error=error,
            raw_excerpt=raw,
        )
        self._feedback(feedback or FEEDBACK_INVALID.format(error=error))
        return StepOutcome(
            step=self._step_no,
            raw_answer=raw[: self.max_raw_chars],
            decision=decision,
            error=f"{err_prefix}: {error}",
        )

    def _validate_proposal(
        self, decision: ModelDecision, raw: str
    ) -> ToolRequest | StepOutcome:
        try:
            request = ToolRequest(
                adapter=decision.adapter or "",
                target=decision.target or "",
                args=decision.args,
                justification=decision.justification or "",
                engagement=self.engagement,
            )
        except ValidationError as exc:
            return self._reject_pre_gateway(
                stage="request_schema",
                error=_first_error(exc),
                raw=raw,
                decision=decision,
            )

        try:
            adapter = get_adapter(request.adapter)
            adapter.args_schema.model_validate(request.args)
        except (AdapterError, KeyError) as exc:
            return self._reject_pre_gateway(
                stage="args_schema",
                error=str(exc),
                raw=raw,
                decision=decision,
                feedback=FEEDBACK_INVALID.format(error=str(exc))
                + _valid_args_example(decision.adapter or ""),
            )
        except ValidationError as exc:
            error = f"args.{_first_error(exc)}"
            return self._reject_pre_gateway(
                stage="args_schema",
                error=error,
                raw=raw,
                decision=decision,
                feedback=FEEDBACK_INVALID.format(error=error)
                + _valid_args_example(request.adapter),
            )

        return request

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
        self._trim_history()

    def _trim_history(self) -> None:
        """Keep [system, initial goal] pinned while bounding message count and chars."""
        if len(self._history) > self.max_history_messages:
            keep_tail = self.max_history_messages - 2
            self._history = self._history[:2] + self._history[-keep_tail:]
        while (
            len(self._history) > _MIN_TRIMMED_HISTORY
            and sum(len(m["content"]) for m in self._history) > self.max_history_chars
        ):
            del self._history[2]


def _first_error(exc: ValidationError) -> str:
    e = exc.errors()[0]
    loc = ".".join(str(p) for p in e["loc"]) or "<root>"
    return f"{loc}: {e['msg']}"


def _valid_args_example(adapter_name: str) -> str:
    """Concrete valid-args example rendered from the live adapter schema.

    Small local models handle a literal example far better than an abstract
    enum buried in a validation error. Rendered from the live Pydantic schema
    so it can never drift from what the gateway actually accepts. Degrades
    to an empty string for unknown adapters or schemas with required fields.
    """
    try:
        adapter = get_adapter(adapter_name)
        payload = adapter.args_schema().model_dump()
    except (AdapterError, KeyError, ValidationError):
        return ""
    rendered = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return f"\n\nValid args example for {adapter_name}: {rendered}"
