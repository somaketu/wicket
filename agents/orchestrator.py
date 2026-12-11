"""The orchestrator: bounded engagement loop over a specialist agent."""

from __future__ import annotations

import logging

from agents.schemas import AgentSession, StepOutcome
from agents.specialist import ChatModel, SpecialistAgent
from security.gateway import ApprovalGateway

LOGGER = logging.getLogger(__name__)

MAX_CONSECUTIVE_BROKEN = 3


class Orchestrator:
    def __init__(
        self,
        gateway: ApprovalGateway,
        model: ChatModel,
        *,
        max_steps: int = 8,
        num_predict: int = 512,
    ) -> None:
        if max_steps < 1:
            raise ValueError("max_steps must be >= 1")
        self.gateway = gateway
        self.model = model
        self.max_steps = max_steps
        self.num_predict = num_predict

    async def run(
        self,
        specialist: str,
        goal: str,
        engagement: str,
        *,
        history: list[dict[str, str]] | None = None,
        pre_messages: list[str] | None = None,
        session: AgentSession | None = None,
    ) -> AgentSession:
        """Run one bounded engagement segment.

        `history` resumes a persisted transcript (Phase 6 `--continue`);
        `pre_messages` are trusted gateway/operator messages (e.g. execution
        results) injected before the first model turn; `session` continues a
        persisted AgentSession instead of starting a fresh one. `max_steps`
        bounds the current segment so `--continue` always gets a fresh turn
        budget after a prior `budget_exhausted` stop.
        """
        agent = SpecialistAgent(
            specialist,
            goal,
            engagement,
            self.gateway,
            self.model,
            num_predict=self.num_predict,
            history=history,
        )
        if pre_messages:
            for msg in pre_messages:
                agent.inject(msg)
        if session is None:
            session = AgentSession(
                engagement=engagement, specialist=specialist, goal=goal
            )
        broken_streak = 0
        segment_steps = 0

        def _finish(status: str, summary: str | None) -> AgentSession:
            session.status = status
            session.summary = summary
            session.transcript = agent.history
            return session

        while segment_steps < self.max_steps:
            outcome: StepOutcome = await agent.step()
            segment_steps += 1
            session.steps.append(outcome)

            if outcome.error:
                broken_streak += 1
                LOGGER.warning(
                    "step %d broken (%d in a row): %s",
                    outcome.step,
                    broken_streak,
                    outcome.error,
                )
                if broken_streak >= MAX_CONSECUTIVE_BROKEN:
                    return _finish(
                        "error",
                        f"aborted after {broken_streak} consecutive broken steps; "
                        f"last error: {outcome.error}",
                    )
                continue

            broken_streak = 0
            if outcome.decision and outcome.decision.action == "done":
                return _finish("complete", outcome.decision.summary)

        return _finish(
            "budget_exhausted",
            f"step budget ({self.max_steps}) exhausted with "
            f"{len(session.queued_hashes())} ticket(s) queued",
        )
