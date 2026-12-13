"""The orchestrator: bounded engagement loop over a specialist agent."""

from __future__ import annotations

import json
import logging

from agents.schemas import AgentSession, StepOutcome
from agents.specialist import ChatModel, SpecialistAgent
from security.gateway import ApprovalGateway

LOGGER = logging.getLogger(__name__)

MAX_CONSECUTIVE_BROKEN = 3
# One verbatim repeat of an identical invalid proposal is enough: the model
# already received the exact schema twice in the system prompt (tool menu +
# decision contract) and the exact validation error + concrete example in its
# feedback, so a repeat demonstrates it cannot adapt. Varied broken proposals
# still get the full MAX_CONSECUTIVE_BROKEN strikes.
MAX_IDENTICAL_INVALID = 2
# Halt a segment when the model repeats an identical duplicate proposal
# after already receiving FEEDBACK_ALREADY_QUEUED / FEEDBACK_DUPLICATE_CLOSED.
MAX_IDENTICAL_DUPLICATE = 2


def _proposal_signature(outcome: StepOutcome) -> str | None:
    """Canonical (adapter, target, args) identity of a parsed propose decision."""
    decision = outcome.decision
    if decision is None or decision.action != "propose":
        return None
    return json.dumps(
        {
            "adapter": decision.adapter,
            "target": decision.target,
            "args": decision.args,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _check_duplicate_loop(
    outcome: StepOutcome,
    seen_queued_hashes: set[str],
    seen_duplicate: dict[str, list[int]],
    queued_count: int,
) -> tuple[str, str] | None:
    """Track duplicate proposals and return (status, summary) when threshold is hit."""
    is_queued_dup = (
        outcome.verdict_stage == "queued"
        and outcome.ticket_hash is not None
        and outcome.ticket_hash in seen_queued_hashes
    )
    if outcome.verdict_stage == "queued" and outcome.ticket_hash is not None:
        seen_queued_hashes.add(outcome.ticket_hash)

    if outcome.verdict_stage != "duplicate" and not is_queued_dup:
        return None
    dup_sig = _proposal_signature(outcome)
    if dup_sig is None:
        return None
    dup_steps = seen_duplicate.setdefault(dup_sig, [])
    dup_steps.append(outcome.step)
    if len(dup_steps) < MAX_IDENTICAL_DUPLICATE:
        return None
    if queued_count > 0:
        return (
            "awaiting_approval",
            f"paused at step {outcome.step}: model repeated an identical duplicate "
            f"proposal {len(dup_steps)}x (first duplicate at step {dup_steps[0]}); "
            f"{queued_count} ticket(s) await operator approval",
        )
    return (
        "error",
        f"aborted at step {outcome.step}: repeated an identical closed duplicate "
        f"proposal {len(dup_steps)}x (first duplicate at step {dup_steps[0]}); "
        f"the model is not adapting to feedback",
    )


def _invalid_signature(outcome: StepOutcome) -> str | None:
    """Canonical identity of a BROKEN step's proposal, for repeat detection.

    Parsed decisions are identified by (adapter, target, args) -- the fields
    that determine validation; justification wording is deliberately ignored.
    Unparseable replies fall back to the raw answer prefix. Healthy steps
    return None.
    """
    if not outcome.error:
        return None
    decision = outcome.decision
    if decision is not None:
        return json.dumps(
            {
                "adapter": decision.adapter,
                "target": decision.target,
                "args": decision.args,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    raw = outcome.raw_answer.strip()
    return f"raw:{raw[:200]}" if raw else None


def _mark_delivered(
    session: AgentSession, feedback_hashes: list[str], prior_step_count: int
) -> None:
    """Gate results-feedback delivery on a completed model round-trip.

    Hashes count as delivered only if the results were actually injected
    AND the model produced at least one reply in THIS segment (any
    raw_answer among the steps appended after the injection,
    session.steps[prior_step_count:]). If Ollama is down or dies before
    returning anything, the hashes stay pending for the next --continue.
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
        # Segment-wide map of invalid-proposal signature -> occurrence step numbers.
        # Non-consecutive repeats still abort because the model already saw the
        # feedback for that exact proposal.
        seen_invalid: dict[str, list[int]] = {}
        seen_queued_hashes: set[str] = set()
        seen_duplicate: dict[str, list[int]] = {}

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
                signature = _invalid_signature(outcome)
                if signature is not None:
                    occurrences = seen_invalid.setdefault(signature, [])
                    occurrences.append(outcome.step)
                    if len(occurrences) >= MAX_IDENTICAL_INVALID:
                        return _finish(
                            "error",
                            f"aborted at step {outcome.step}: repeated the "
                            f"identical invalid proposal {len(occurrences)}x "
                            f"(first seen at step {occurrences[0]}); the model "
                            f"is not adapting to feedback. "
                            f"last error: {outcome.error}",
                        )
                if broken_streak >= MAX_CONSECUTIVE_BROKEN:
                    return _finish(
                        "error",
                        f"aborted after {broken_streak} consecutive broken steps; "
                        f"last error: {outcome.error}",
                    )
                continue

            broken_streak = 0
            dup_halt = _check_duplicate_loop(
                outcome,
                seen_queued_hashes,
                seen_duplicate,
                len(session.queued_hashes()),
            )
            if dup_halt is not None:
                return _finish(*dup_halt)

            if outcome.decision and outcome.decision.action == "done":
                return _finish("complete", outcome.decision.summary)

        return _finish(
            "budget_exhausted",
            f"step budget ({self.max_steps}) exhausted with "
            f"{len(session.queued_hashes())} ticket(s) queued",
        )
