"""ISSUE-024 acceptance tests: submit() must never overwrite an existing ticket.

Before the fix, an identical re-proposal reset an APPROVED/EXECUTED ticket to
awaiting_approval, which (a) silently voided human approvals and (b) let a
re-approved ticket execute a second time -- the single-use seal was destroyed.
"""

from __future__ import annotations

import json

import pytest

from security.audit import AuditChain
from security.gateway import ApprovalError, ApprovalGateway
from tests.conftest import FakeClock, make_request, make_scope


def submit_approve_execute(gateway) -> str:
    """Drive one request through the full lifecycle, return its task hash."""
    h = gateway.submit(make_request()).ticket.task_hash
    gateway.approve(h)
    gateway.mark_executed(h)
    return h


# -- gateway level ------------------------------------------------------------


def test_resubmit_of_awaiting_ticket_is_duplicate_not_new(gateway):
    req = make_request()
    v1 = gateway.submit(req)
    v2 = gateway.submit(req)
    assert v2.allowed and v2.duplicate
    assert v2.ticket.task_hash == v1.ticket.task_hash
    assert len(gateway.tickets()) == 1
    types = [r["event"]["type"] for r in gateway.audit.records()]
    assert types == ["proposed", "duplicate_proposed"]  # no second "proposed"


def test_resubmit_of_approved_ticket_keeps_approval_intact(gateway):
    h = gateway.submit(make_request()).ticket.task_hash
    gateway.approve(h)
    v2 = gateway.submit(make_request())
    assert not v2.allowed and v2.stage == "duplicate"
    assert gateway.find_ticket(h).state.value == "approved"
    # the human approval still works: binding check passes
    gateway.verify_for_execution(h, "dnsx", "lab01.example.local", {"type": "A"}, "low")


def test_resubmit_of_executed_ticket_cannot_break_single_use(gateway):
    h = submit_approve_execute(gateway)
    v2 = gateway.submit(make_request())
    assert not v2.allowed and v2.stage == "duplicate"
    assert gateway.find_ticket(h).state.value == "executed"
    with pytest.raises(ApprovalError, match="awaiting_approval"):
        gateway.approve(h)  # cannot be re-approved
    with pytest.raises(ApprovalError, match="executed"):
        gateway.verify_for_execution(h, "dnsx", "lab01.example.local", {"type": "A"}, "low")


def test_resubmit_of_rejected_ticket_stays_rejected(gateway):
    h = gateway.submit(make_request()).ticket.task_hash
    gateway.reject(h, reason="operator refusal")
    v2 = gateway.submit(make_request())
    assert not v2.allowed and v2.stage == "duplicate"
    assert gateway.find_ticket(h).state.value == "rejected"


def test_duplicate_resubmit_replays_to_the_same_state(tmp_path, policy):
    """Restart-safety: the executed seal must survive a replay of the attacked log."""
    clock = FakeClock()
    path = str(tmp_path / "audit.jsonl")
    gw1 = ApprovalGateway(
        make_scope(), policy, AuditChain(path, clock=clock), clock=clock
    )
    h = submit_approve_execute(gw1)
    gw1.submit(make_request())  # the attack: identical re-proposal after execution

    gw2 = ApprovalGateway(
        make_scope(), policy, AuditChain(path, clock=clock), clock=clock
    )
    assert gw2.find_ticket(h).state.value == "executed"
    ok, _ = gw2.audit.verify()
    assert ok


# -- agent level --------------------------------------------------------------


class FakeAnswer:
    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.reasoning = ""


class FakeModel:
    def __init__(self, script: list[str]) -> None:
        self.script = list(script)
        self.calls: list[list[dict]] = []

    async def chat(self, messages, *, num_predict=None, **kwargs) -> FakeAnswer:
        self.calls.append(list(messages))
        return FakeAnswer(self.script.pop(0))


def decision(**kw) -> str:
    return json.dumps({"action": "propose", **kw})


GOOD = decision(
    adapter="subfinder",
    target="lab01.example.local",
    args={"threads": 10},
    justification="passive enumeration first",
)


@pytest.mark.asyncio
async def test_agent_repeating_executed_proposal_gets_duplicate_feedback(gateway):
    from agents.specialist import SpecialistAgent

    model = FakeModel([GOOD, GOOD, GOOD])
    agent = SpecialistAgent("recon", "g", "lab-demo", gateway, model)

    out1 = await agent.step()  # queued
    assert out1.queued

    # human approves and executes between model turns
    h = out1.ticket_hash
    gateway.approve(h)
    gateway.mark_executed(h)

    out2 = await agent.step()  # identical re-proposal after execution
    assert not out2.verdict_allowed
    assert out2.verdict_stage == "duplicate"
    assert gateway.find_ticket(h).state.value == "executed"

    feedback = agent.history[-1]["content"]
    assert "DUPLICATE" in feedback and "already recorded" in feedback
    types = [r["event"]["type"] for r in gateway.audit.records()]
    assert types.count("proposed") == 1
    assert types.count("duplicate_proposed") == 1


@pytest.mark.asyncio
async def test_orchestrator_halts_duplicate_queued_proposal_loop(gateway):
    """ISSUE-050: repeating an already-queued proposal pauses cleanly as awaiting_approval."""
    from agents.orchestrator import Orchestrator

    # 1 initial queue + 2 duplicate repeats -> halts at step 3 instead of burning max_steps=8
    model = FakeModel([GOOD] * 8)
    orch = Orchestrator(gateway, model, max_steps=8)
    session = await orch.run("recon", "enumerate lab01", "lab-demo")

    assert session.status == "awaiting_approval"
    assert len(session.steps) == 3
    assert len(session.queued_hashes()) == 1
    assert "await operator approval" in (session.summary or "")


@pytest.mark.asyncio
async def test_orchestrator_aborts_duplicate_closed_proposal_loop(gateway):
    """ISSUE-050: repeating an already-executed proposal with no open tickets aborts as error."""
    from agents.orchestrator import Orchestrator

    # Pre-close the exact GOOD subfinder proposal
    pre = gateway.submit(
        make_request(
            adapter="subfinder",
            target="lab01.example.local",
            args={"threads": 10},
        )
    ).ticket.task_hash
    gateway.approve(pre)
    gateway.mark_executed(pre)
    model = FakeModel([GOOD] * 6)
    orch = Orchestrator(gateway, model, max_steps=6)
    session = await orch.run("recon", "enumerate lab01", "lab-demo")

    assert session.status == "error"
    assert len(session.steps) == 2
    assert "closed duplicate proposal" in (session.summary or "")
