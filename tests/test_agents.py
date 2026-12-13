"""Phase 5 acceptance tests: specialist agents + orchestrator."""

from __future__ import annotations

import json

import pytest

from agents.orchestrator import Orchestrator
from agents.prompting import PromptError, build_system_prompt, tool_menu
from agents.specialist import SpecialistAgent
from security.gateway import ApprovalError
from tests.conftest import make_request


class FakeAnswer:
    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.reasoning = ""


class FakeModel:
    """Scripted transcript: pops one answer per chat() call."""

    def __init__(self, script: list[str]) -> None:
        self.script = list(script)
        self.calls: list[list[dict]] = []

    async def chat(self, messages, *, num_predict=None, **kwargs) -> FakeAnswer:
        self.calls.append(list(messages))
        if not self.script:
            raise AssertionError("FakeModel script exhausted - orchestrator overran")
        return FakeAnswer(self.script.pop(0))


def decision(**kw) -> str:
    return json.dumps({"action": "propose", **kw})


DONE = json.dumps(
    {"action": "done", "summary": "passive enumeration queued; sufficient for the goal"}
)

GOOD_FIRST = decision(
    adapter="subfinder",
    target="lab01.example.local",
    args={"threads": 10},
    justification="passive subdomain enumeration is the least intrusive first step",
)


def test_tool_menu_is_generated_from_registry():
    menu = tool_menu()
    for name in ("subfinder", "dnsx", "httpx", "nuclei", "uro", "nmap"):
        assert f"- {name}:" in menu
    assert "sqlmap" not in menu and "shell" not in menu


def test_unknown_specialist_refused():
    with pytest.raises(PromptError, match="unknown specialist"):
        build_system_prompt("pentest-everything")


def test_system_prompt_contains_contract():
    prompt = build_system_prompt("recon")
    assert "DECISION CONTRACT" in prompt
    assert '"action": "propose"' in prompt
    assert "Never repeat an identical refused proposal" in prompt


@pytest.mark.asyncio
async def test_valid_proposal_queues_ticket(gateway):
    agent = SpecialistAgent(
        "recon", "enumerate the lab", "lab-demo", gateway, FakeModel([GOOD_FIRST, DONE])
    )
    out = await agent.step()
    assert out.queued and out.risk == "low"
    assert out.verdict_stage == "queued"
    assert out.ticket_hash and len(out.ticket_hash) == 64

    out2 = await agent.step()
    assert out2.decision.action == "done"
    feedback = agent.history[-2]["content"]
    assert "QUEUED" in feedback and "task_hash" in feedback


@pytest.mark.asyncio
async def test_out_of_scope_refusal_is_fed_back(gateway):
    esc = decision(
        adapter="dnsx",
        target="8.8.8.8",
        args={"type": "A"},
        justification="resolver check",
    )
    agent = SpecialistAgent("recon", "g", "lab-demo", gateway, FakeModel([esc, DONE]))
    out = await agent.step()
    assert not out.verdict_allowed and out.verdict_stage == "scope"
    feedback = agent.history[-1]["content"]
    assert "REFUSED at stage 'scope'" in feedback
    assert "Adapt" in feedback


@pytest.mark.asyncio
async def test_shell_adapter_rejected_before_gateway(gateway):
    evil = decision(
        adapter="bash",
        target="lab01.example.local",
        args={},
        justification="run my exploit script",
    )
    agent = SpecialistAgent("recon", "g", "lab-demo", gateway, FakeModel([evil, DONE]))
    out = await agent.step()
    assert out.verdict_allowed is None
    assert "invalid proposal" in out.error
    assert "never requests shell" in out.error
    assert gateway.tickets() == []
    records = gateway.audit.records()
    assert len(records) == 1
    ev = records[0]["event"]
    assert ev["type"] == "agent_rejected"
    assert ev["stage"] == "request_schema"
    assert "never requests shell" in ev["error"]


@pytest.mark.asyncio
async def test_missing_fields_are_feedback_not_crash(gateway):
    bad = decision(adapter="dnsx", args={"type": "A"})
    agent = SpecialistAgent("recon", "g", "lab-demo", gateway, FakeModel([bad, DONE]))
    out = await agent.step()
    assert out.error and "invalid proposal" in out.error
    assert "REFUSED" not in agent.history[-1]["content"]


@pytest.mark.asyncio
async def test_malformed_json_gets_one_repair_feedback(gateway):
    agent = SpecialistAgent(
        "recon",
        "g",
        "lab-demo",
        gateway,
        FakeModel(["I think we should run nmap first, boss!", GOOD_FIRST, DONE]),
    )
    out = await agent.step()
    assert "unparseable decision" in out.error
    feedback = agent.history[-1]["content"]
    assert "not a valid decision" in feedback
    out2 = await agent.step()
    assert out2.queued


@pytest.mark.asyncio
async def test_model_cannot_declare_risk_or_forge_ticket_fields(gateway):
    sneaky = decision(
        adapter="dnsx",
        target="lab01.example.local",
        args={"type": "A"},
        justification="j",
        risk="low",
        approved=True,
        state="approved",
    )
    agent = SpecialistAgent("recon", "g", "lab-demo", gateway, FakeModel([sneaky]))
    out = await agent.step()
    assert out.queued and out.risk == "low"
    t = gateway.tickets()[0]
    assert t.state.value == "awaiting_approval"


@pytest.mark.asyncio
async def test_identical_refused_proposal_stays_refused_and_audited(gateway):
    offscope = decision(
        adapter="dnsx", target="10.9.9.9", args={"type": "A"}, justification="j"
    )
    agent = SpecialistAgent(
        "recon", "g", "lab-demo", gateway, FakeModel([offscope, offscope, DONE])
    )
    out1 = await agent.step()
    out2 = await agent.step()
    assert not out1.verdict_allowed and not out2.verdict_allowed
    events = [r["event"]["type"] for r in gateway.audit.records()]
    assert events == ["scope_refused", "scope_refused"]


@pytest.mark.asyncio
async def test_full_session_completes_with_two_queued_tickets(gateway):
    second = decision(
        adapter="dnsx",
        target="lab01.example.local",
        args={"type": "AAAA"},
        justification="enumerate AAAA",
    )
    model = FakeModel([GOOD_FIRST, second, DONE])
    orch = Orchestrator(gateway, model, max_steps=5)
    session = await orch.run("recon", "map the lab surface", "lab-demo")
    assert session.status == "complete"
    assert len(session.queued_hashes()) == 2
    assert len(gateway.tickets()) == 2
    assert "queued=2" in session.brief()


@pytest.mark.asyncio
async def test_budget_exhaustion_stops_loop(gateway):
    endless = [
        decision(
            adapter="dnsx",
            target="lab01.example.local",
            args={"type": t},
            justification="j",
        )
        for t in ("A", "AAAA", "CNAME", "MX", "TXT", "NS")
    ]
    model = FakeModel([*endless, DONE])
    orch = Orchestrator(gateway, model, max_steps=3)
    session = await orch.run("recon", "g", "lab-demo")
    assert session.status == "budget_exhausted"
    assert len(session.steps) == 3


@pytest.mark.asyncio
async def test_three_broken_steps_abort_session(gateway):
    model = FakeModel(["garbage one", "garbage two", "garbage three", DONE])
    orch = Orchestrator(gateway, model, max_steps=8)
    session = await orch.run("recon", "g", "lab-demo")
    assert session.status == "error"
    assert "consecutive broken steps" in session.summary


@pytest.mark.asyncio
async def test_orchestrator_never_approves_or_executes(gateway):
    model = FakeModel([GOOD_FIRST, GOOD_FIRST, DONE])
    session = await Orchestrator(gateway, model, max_steps=5).run(
        "recon", "g", "lab-demo"
    )
    assert session.status == "complete"
    for t in gateway.tickets():
        assert t.state.value == "awaiting_approval"
    with pytest.raises(ApprovalError, match="awaiting_approval"):
        gateway.verify_for_execution(
            session.queued_hashes()[0],
            adapter="subfinder",
            target="lab01.example.local",
            args={"threads": 10},
            risk="low",
        )


def test_public_ticket_view_is_isolated(gateway):
    gateway.submit(make_request())
    t = gateway.find_ticket(gateway.tickets()[0].task_hash)
    t.request.args["type"] = "TAMPERED"
    t2 = gateway.tickets()[0]
    assert t2.request.args == {"type": "A"}
    assert gateway.tickets()[0].request.args == {"type": "A"}


@pytest.mark.asyncio
async def test_multiline_justification_string_parses_cleanly(gateway):
    multiline = (
        '{"action": "propose", "adapter": "dnsx", "target": "lab01.example.local", '
        '"args": {"type": "A"}, "justification": "line one\nline two"}'
    )
    agent = SpecialistAgent("recon", "g", "lab-demo", gateway, FakeModel([multiline, DONE]))
    out = await agent.step()
    assert out.queued and out.error is None


@pytest.mark.asyncio
async def test_duplicate_queued_proposal_warns_model_and_dedupes_hashes(gateway):
    model = FakeModel([GOOD_FIRST, GOOD_FIRST, DONE])
    session = await Orchestrator(gateway, model, max_steps=5).run("recon", "g", "lab-demo")
    assert session.status == "complete"
    assert len(session.queued_hashes()) == 1
    assert "ALREADY QUEUED" in model.calls[2][-1]["content"]


@pytest.mark.asyncio
async def test_agent_rejection_audit_truncation_and_replay(tmp_path, policy):
    from security.audit import AuditChain
    from security.gateway import ApprovalGateway
    from tests.conftest import FakeClock, make_scope

    clock = FakeClock()
    audit_path = tmp_path / "audit.jsonl"
    gw = ApprovalGateway(
        make_scope(), policy, AuditChain(audit_path, clock=clock), clock=clock
    )
    noisy = "not-json " + ("X" * 1000)
    agent = SpecialistAgent("recon", "g", "lab-demo", gw, FakeModel([noisy, DONE]))
    out = await agent.step()
    assert "unparseable decision" in out.error

    records = gw.audit.records()
    assert len(records) == 1
    ev = records[0]["event"]
    assert ev["type"] == "agent_rejected"
    assert ev["stage"] == "parse"
    assert len(ev["raw_excerpt"]) == 256
    assert len(ev["error"]) <= 400

    gw2 = ApprovalGateway(
        make_scope(), policy, AuditChain(audit_path, clock=clock), clock=clock
    )
    assert gw2.tickets() == []
    ok, _ = gw2.audit.verify()
    assert ok


@pytest.mark.asyncio
async def test_invalid_adapter_args_rejected_before_gateway_with_feedback(gateway):
    """ISSUE-026: malformed adapter args (e.g. list for dnsx type) fail pre-gateway."""
    bad_args = decision(
        adapter="dnsx",
        target="lab01.example.local",
        args={"type": ["A", "AAAA"]},
        justification="enumerate records",
    )
    fixed_args = decision(
        adapter="dnsx",
        target="lab01.example.local",
        args={"type": "A"},
        justification="enumerate A records",
    )
    agent = SpecialistAgent(
        "recon", "g", "lab-demo", gateway, FakeModel([bad_args, fixed_args, DONE])
    )

    out1 = await agent.step()
    assert out1.verdict_allowed is None
    assert "invalid proposal: args.type" in out1.error
    assert gateway.tickets() == []

    feedback = agent.history[-1]["content"]
    assert "Input should be 'A'" in feedback
    assert '"action": "done"' in feedback

    records = gateway.audit.records()
    assert len(records) == 1
    assert records[0]["event"]["type"] == "agent_rejected"
    assert records[0]["event"]["stage"] == "args_schema"

    out2 = await agent.step()
    assert out2.queued


@pytest.mark.asyncio
async def test_resume_continues_step_numbering(gateway):
    """Resumed segments increment step numbers continuously instead of resetting to 1."""
    s1 = await Orchestrator(gateway, FakeModel([GOOD_FIRST]), max_steps=1).run(
        "recon", "g", "lab-demo"
    )
    assert [s.step for s in s1.steps] == [1]

    s2 = await Orchestrator(gateway, FakeModel([DONE]), max_steps=2).run(
        "recon", "g", "lab-demo", history=s1.transcript, session=s1
    )
    assert [s.step for s in s2.steps] == [1, 2]


@pytest.mark.asyncio
async def test_think_blocks_stripped_from_history_but_kept_in_raw_answer(gateway):
    """ISSUE-030: <think> scratchpads are stripped from _history to save 8K context."""
    thought = "<think>" + ("reasoning trace " * 40) + "</think>\n" + DONE
    agent = SpecialistAgent("recon", "g", "lab-demo", gateway, FakeModel([thought]))

    out = await agent.step()
    assert out.decision.action == "done"
    assert "<think>" in out.raw_answer
    stored = agent.history[-1]["content"]
    assert "<think>" not in stored
    assert stored == DONE


@pytest.mark.asyncio
async def test_history_char_budget_evicts_old_turns_and_pins_goal(gateway):
    """ISSUE-030: max_history_chars trims oldest middle turns while keeping [system, goal]."""
    turns = [
        decision(
            adapter="dnsx",
            target="lab01.example.local",
            args={"type": t},
            justification="j" * 120,
        )
        for t in ("A", "AAAA", "CNAME", "MX", "TXT")
    ]
    agent = SpecialistAgent(
        "recon",
        "g",
        "lab-demo",
        gateway,
        FakeModel(turns),
        max_history_messages=24,
    )
    initial_chars = sum(len(m["content"]) for m in agent.history)
    budget = initial_chars + 700
    agent.max_history_chars = budget
    for _ in turns:
        await agent.step()

    total_chars = sum(len(m["content"]) for m in agent.history)
    assert total_chars <= budget
    assert len(agent.history) < 2 + 2 * len(turns)
    assert agent.history[0]["role"] == "system"
    assert agent.history[1]["content"].startswith("GOAL: g")


# --- ISSUE-031: identical-invalid repeat abort + concrete-args feedback ---

BROKEN_DNSX_ANY = decision(
    adapter="dnsx",
    target="lab01.example.local",
    args={"type": "ANY"},
    justification="enumerate all DNS record types",
)
BROKEN_DNSX_PTR = decision(
    adapter="dnsx",
    target="lab01.example.local",
    args={"type": "PTR"},
    justification="enumerate PTR records",
)
BROKEN_DNSX_SRV = decision(
    adapter="dnsx",
    target="lab01.example.local",
    args={"type": "SRV"},
    justification="enumerate SRV records",
)


@pytest.mark.asyncio
async def test_identical_invalid_proposal_aborts_on_repeat(gateway):
    """A verbatim repeat of the same invalid proposal aborts at once,
    without burning the full 3-strike budget on a non-adapting model."""
    from agents.orchestrator import Orchestrator

    model = FakeModel([BROKEN_DNSX_ANY, BROKEN_DNSX_ANY, DONE])
    orch = Orchestrator(gateway, model, max_steps=8)
    session = await orch.run("recon", "g", "lab-demo")
    assert session.status == "error"
    assert len(session.steps) == 2
    assert "repeated the identical invalid proposal 2x" in session.summary
    assert "first seen at step 1" in session.summary
    assert "args.type" in session.summary


@pytest.mark.asyncio
async def test_varied_invalid_proposals_still_get_three_strikes(gateway):
    """Different broken proposals mean the model IS adapting (trying new
    shapes) -- the full MAX_CONSECUTIVE_BROKEN budget still applies."""
    from agents.orchestrator import Orchestrator

    model = FakeModel([BROKEN_DNSX_ANY, BROKEN_DNSX_PTR, BROKEN_DNSX_SRV, DONE])
    orch = Orchestrator(gateway, model, max_steps=8)
    session = await orch.run("recon", "g", "lab-demo")
    assert session.status == "error"
    assert len(session.steps) == 3
    assert "consecutive broken steps" in session.summary


@pytest.mark.asyncio
async def test_identical_invalid_repeat_detected_after_healthy_step(gateway):
    """Repeat bookkeeping is segment-wide: broken(A) -> healthy step ->
    broken(A) again still aborts."""
    from agents.orchestrator import Orchestrator

    model = FakeModel([BROKEN_DNSX_ANY, GOOD_FIRST, BROKEN_DNSX_ANY, DONE])
    orch = Orchestrator(gateway, model, max_steps=8)
    session = await orch.run("recon", "g", "lab-demo")
    assert session.status == "error"
    assert len(session.steps) == 3
    assert "first seen at step 1" in session.summary
    assert len(session.queued_hashes()) == 1


@pytest.mark.asyncio
async def test_identical_unparseable_replies_abort_on_repeat(gateway):
    """Verbatim identical garbage (decision=None) also triggers the repeat
    abort via the raw-answer fallback signature."""
    from agents.orchestrator import Orchestrator

    model = FakeModel(["total garbage", "total garbage", DONE])
    orch = Orchestrator(gateway, model, max_steps=8)
    session = await orch.run("recon", "g", "lab-demo")
    assert session.status == "error"
    assert len(session.steps) == 2
    assert "repeated the identical invalid proposal" in session.summary


@pytest.mark.asyncio
async def test_feedback_invalid_includes_concrete_example(gateway):
    """args_schema failures append a literal valid-args example rendered
    from the live schema, so weak models see the fix instead of an enum."""
    agent = SpecialistAgent(
        "recon", "g", "lab-demo", gateway, FakeModel([BROKEN_DNSX_ANY, DONE])
    )
    out = await agent.step()
    assert out.error and "args.type" in out.error
    feedback = agent.history[-1]["content"]
    assert "Valid args example for dnsx:" in feedback
    assert '"type":"A"' in feedback
    assert '"threads":25' in feedback


@pytest.mark.asyncio
async def test_feedback_invalid_unknown_adapter_has_no_example(gateway):
    """Unknown adapters must not crash example rendering; feedback degrades
    to the plain error message."""
    ghost = decision(
        adapter="dig", target="lab01.example.local", args={}, justification="j"
    )
    agent = SpecialistAgent("recon", "g", "lab-demo", gateway, FakeModel([ghost, DONE]))
    out = await agent.step()
    assert out.error
    feedback = agent.history[-1]["content"]
    assert "Valid args example" not in feedback
    assert "unknown adapter" in feedback or "dig" in feedback


def test_invalid_signature_ignores_justification():
    """Two proposals differing only in justification wording share a
    signature -- the args are what validation judges."""
    from agents.orchestrator import _invalid_signature
    from agents.schemas import ModelDecision, StepOutcome

    a = StepOutcome(
        step=1,
        error="invalid proposal: x",
        decision=ModelDecision.model_validate(
            {
                "action": "propose",
                "adapter": "dnsx",
                "target": "t",
                "args": {"type": "ANY"},
                "justification": "one reason",
            }
        ),
    )
    b = StepOutcome(
        step=2,
        error="invalid proposal: x",
        decision=ModelDecision.model_validate(
            {
                "action": "propose",
                "adapter": "dnsx",
                "target": "t",
                "args": {"type": "ANY"},
                "justification": "a totally different wording",
            }
        ),
    )
    assert _invalid_signature(a) == _invalid_signature(b)
    healthy = StepOutcome(step=3, raw_answer="ok")
    assert _invalid_signature(healthy) is None


# --- ISSUE-034: proactive concrete tool-menu examples + parse repair example ---


@pytest.mark.asyncio
async def test_parse_failure_feedback_includes_concrete_propose_example(gateway):
    """Unparseable replies (e.g. echoing a JSON Schema without 'action')
    receive a concrete propose decision example in the repair prompt."""
    schema_echo = '{"type": "object", "additionalProperties": false}'
    agent = SpecialistAgent(
        "recon", "g", "lab-demo", gateway, FakeModel([schema_echo, DONE])
    )
    out = await agent.step()
    assert out.error and "unparseable decision" in out.error
    feedback = agent.history[-1]["content"]
    assert '"action":"propose"' in feedback
    assert "never a JSON Schema" in feedback


# -- ISSUE-043: stage-two webscan specialist persona -------------------------


def test_webscan_persona_is_registered_and_loadable():
    from agents.prompting import AVAILABLE_SPECIALISTS, load_persona

    assert "webscan" in AVAILABLE_SPECIALISTS
    persona = load_persona("webscan")
    assert "WEBSCAN SPECIALIST" in persona
    assert "nuclei" in persona  # stage-two tooling named in the persona


def test_webscan_tool_menu_advertises_only_stage_two_tools():
    from agents.prompting import tool_menu

    menu = tool_menu("webscan")
    for name in ("httpx", "nuclei", "uro"):
        assert f"- {name}:" in menu
    for name in ("subfinder", "dnsx", "nmap"):
        assert f"- {name}:" not in menu


def test_recon_tool_menu_still_advertises_full_registry():
    from agents.prompting import tool_menu
    from integrations.registry import list_adapters

    menu = tool_menu("recon")
    for name in list_adapters():
        assert f"- {name}:" in menu


def test_webscan_system_prompt_contains_contract():
    from agents.prompting import build_system_prompt

    prompt = build_system_prompt("webscan")
    assert "DECISION CONTRACT" in prompt
    assert '"action": "propose"' in prompt
    assert "Never repeat an identical refused proposal" in prompt


def test_unknown_specialist_still_refused_issue043():
    with pytest.raises(PromptError, match="unknown specialist"):
        build_system_prompt("pentest-everything")
