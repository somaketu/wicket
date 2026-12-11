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

    async def run(self, specialist: str, goal: str, engagement: str) -> AgentSession:
        agent = SpecialistAgent(
            specialist,
            goal,
            engagement,
            self.gateway,
            self.model,
            num_predict=self.num_predict,
        )
        session = AgentSession(
            engagement=engagement, specialist=specialist, goal=goal
        )
        broken_streak = 0

        while len(session.steps) < self.max_steps:
            outcome: StepOutcome = await agent.step()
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
                    session.status = "error"
                    session.summary = (
                        f"aborted after {broken_streak} consecutive broken steps; "
                        f"last error: {outcome.error}"
                    )
                    return session
                continue

            broken_streak = 0
            if outcome.decision and outcome.decision.action == "done":
                session.status = "complete"
                session.summary = outcome.decision.summary
                return session

        session.status = "budget_exhausted"
        session.summary = (
            f"step budget ({self.max_steps}) exhausted with "
            f"{len(session.queued_hashes())} ticket(s) queued"
        )
        return session
