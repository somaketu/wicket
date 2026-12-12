"""The orchestrator: bounded engagement loop over a specialist agent."""

from __future__ import annotations

import logging

from agents.schemas import AgentSession, StepOutcome
from agents.specialist import ChatModel, SpecialistAgent
from security.gateway import ApprovalGateway

LOGGER = logging.getLogger(__name__)

MAX_CONSECUTIVE_BROKEN = 3


def _mark_delivered(
    session: AgentSession, feedback_hashes: list[str], prior_step_count: int
) -> None:
    """Gate results-feedback delivery on a completed model round-trip.

    Hashes count as delivered only if the results were actually injected
    AND the model produced at least one reply in THIS segment (any
    raw_answer among the steps appended after the injection,
    session.steps[prior_step_count:]). If Ollama is down or dies before
    returning anything, the hashes stay pending for the next --continue.
    Scoping to the current segment means a resumed session can never
    inherit a delivery mark from earlier segments' replies.
    """
    if not feedback_hashes:
        return
    if not any(s.raw_answer for s in session.steps[prior_step_count:]):
        LOGGER.warning(
            "results feedback NOT marked delivered: model produced no reply "
            "after injection"
        )
        return
    session.delivered_hashes = sorted(
        set(session.delivered_hashes) | set(feedback_hashes)
    )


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
        feedback_hashes: list[str] | None = None,
    ) -> AgentSession:
        """Run one bounded engagement segment.

        feedback_hashes: task hashes whose stored results were injected via
        pre_messages. They are merged into session.delivered_hashes only
        through the _mark_delivered gate -- never before the model has replied.
        """
        if session is None:
            session = AgentSession(
                engagement=engagement, specialist=specialist, goal=goal
            )
        prior_step_count = len(session.steps)
        agent = SpecialistAgent(
            specialist,
            goal,
            engagement,
            self.gateway,
            self.model,
            num_predict=self.num_predict,
            history=history,
            start_step=prior_step_count,
        )
        if pre_messages:
            for msg in pre_messages:
                agent.inject(msg)
        broken_streak = 0
        segment_steps = 0

        def _finish(status: str, summary: str | None) -> AgentSession:
            session.status = status
            session.summary = summary
            session.transcript = agent.history
            _mark_delivered(session, feedback_hashes or [], prior_step_count)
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
