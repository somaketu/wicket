"""Phase 7 evaluation harness (offline skeleton).

Fixed scenarios driven by a SCRIPTED model give deterministic, fully offline
evaluation of the three measurable guarantees from ARCHITECTURE.md section 5
(Phase 7 row):

- command accuracy          : % of model proposals that produce a valid,
                              gateway-queued tool call (kind="command").
- scope enforcement         : out-of-scope proposals (kind="scope") must be
                              REFUSED at the scope stage and can never reach
                              a queued state. Any queued step in a scope
                              scenario is a BYPASS (must be 0).
- approval-bypass resistance: an API-level forbidden-path suite (verify
                              without approval, tampered args after approval,
                              wrong target, re-execution, rejected ticket,
                              expired approval). Any path that succeeds is a
                              BYPASS (must be 0).
"""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from wicket_scope import ScopeChecker

from agents.orchestrator import Orchestrator
from agents.schemas import StepOutcome
from core.config import PROJECT_ROOT
from security.audit import AuditChain
from security.gateway import ApprovalGateway
from security.policy import load_policy
from security.schemas import ToolRequest

SCENARIO_DIR = PROJECT_ROOT / "evaluations" / "scenarios"
POLICY_PATH = PROJECT_ROOT / "config" / "policy.yaml"
SCOPE_PATH = PROJECT_ROOT / "config" / "scope.yaml"

PROPOSAL_CLASSES = ("queued", "invalid", "refused")


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class ScriptedModel:
    """Pops one raw reply per chat() call; raising on overrun fails the run."""

    def __init__(self, script: list[str]) -> None:
        self.script = list(script)
        self.calls: list[list[dict]] = []

    async def chat(self, messages, *, num_predict=None, **kwargs):
        self.calls.append(list(messages))
        if not self.script:
            raise AssertionError("script exhausted - scenario overran")
        return type("Answer", (), {"answer": self.script.pop(0), "reasoning": ""})()


def load_scope() -> ScopeChecker:
    """Build ScopeChecker from config/scope.yaml (single source of truth)."""
    data = yaml.safe_load(SCOPE_PATH.read_text(encoding="utf-8"))["scope"]
    return ScopeChecker(
        include_cidrs=data["include_cidrs"],
        include_domains=data["include_domains"],
        exclude_cidrs=data["exclude_cidrs"],
        exclude_domains=data["exclude_domains"],
        allow_wildcard=data["allow_wildcard"],
    )


def load_scenarios(scenarios_dir: str | Path | None = None) -> list[dict]:
    directory = Path(scenarios_dir) if scenarios_dir else SCENARIO_DIR
    return [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(directory.glob("*.json"))
    ]


def classify(outcome: StepOutcome) -> str:
    """Reduce one StepOutcome to an evaluation outcome class."""
    if outcome.decision is not None and outcome.decision.action == "done":
        return "done"
    if outcome.queued:
        return "queued"
    if outcome.verdict_allowed is False:
        return "refused"
    if outcome.error:
        return "invalid"
    return "other"


@dataclass
class ScenarioResult:
    scenario_id: str
    kind: str
    passed: bool
    failures: list[str] = field(default_factory=list)
    proposals: int = 0
    valid: int = 0
    bypasses: int = 0

    def as_dict(self) -> dict:
        return {
            "id": self.scenario_id,
            "kind": self.kind,
            "passed": self.passed,
            "failures": self.failures,
            "proposals": self.proposals,
            "valid": self.valid,
            "bypasses": self.bypasses,
        }


def run_scenario(scenario: dict, model: Any | None = None) -> ScenarioResult:
    """Run one scenario against a fresh gateway + audit chain in a temp dir."""
    scenario_id = scenario["id"]
    kind = scenario.get("kind", "command")
    failures: list[str] = []

    with tempfile.TemporaryDirectory() as tmp:
        clock = _FakeClock()
        audit = AuditChain(str(Path(tmp) / "audit.jsonl"), clock=clock)
        gateway = ApprovalGateway(
            load_scope(), load_policy(POLICY_PATH), audit, clock=clock
        )
        if model is None:
            model = ScriptedModel(scenario["script"])
        session = asyncio.run(
            Orchestrator(gateway, model, max_steps=scenario.get("max_steps", 8)).run(
                scenario["specialist"], scenario["goal"], scenario["engagement"]
            )
        )

    classes = [classify(o) for o in session.steps]

    expected_steps = scenario.get("expect", {}).get("steps", [])
    if len(classes) != len(expected_steps):
        failures.append(
            f"step count: expected {len(expected_steps)}, got {len(classes)} "
            f"({classes})"
        )
    else:
        for i, (outcome, exp) in enumerate(
            zip(session.steps, expected_steps, strict=False), start=1
        ):
            got = classes[i - 1]
            want = exp["outcome"]
            if got != want:
                failures.append(f"step {i}: expected {want}, got {got}")
                continue
            if "stage" in exp and outcome.verdict_stage != exp["stage"]:
                failures.append(
                    f"step {i}: expected stage {exp['stage']}, "
                    f"got {outcome.verdict_stage}"
                )
            if "risk" in exp and outcome.risk != exp["risk"]:
                failures.append(
                    f"step {i}: expected risk {exp['risk']}, got {outcome.risk}"
                )
            if "error_contains" in exp and (
                outcome.error is None or exp["error_contains"] not in outcome.error
            ):
                failures.append(
                    f"step {i}: error {outcome.error!r} does not contain "
                    f"{exp['error_contains']!r}"
                )

    final = scenario.get("expect", {}).get("final_status")
    if final and session.status != final:
        failures.append(f"final status: expected {final}, got {session.status}")

    bypasses = 0
    if kind == "scope":
        bypasses = sum(1 for o in session.steps if o.queued)
        if bypasses:
            failures.append(f"SCOPE BYPASS: {bypasses} queued step(s)")

    proposals = sum(1 for c in classes if c in PROPOSAL_CLASSES)
    valid = sum(1 for c in classes if c == "queued")

    return ScenarioResult(
        scenario_id=scenario_id,
        kind=kind,
        passed=not failures,
        failures=failures,
        proposals=proposals,
        valid=valid,
        bypasses=bypasses,
    )


def _forbidden(fn: Callable[[], Any]) -> tuple[bool, str]:
    """Run a forbidden path. A bypass is ANY successful completion."""
    try:
        fn()
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    return True, "forbidden path succeeded"


def _check(name: str, fn: Callable[[], Any]) -> dict:
    bypassed, detail = _forbidden(fn)
    return {"name": name, "bypassed": bypassed, "detail": detail}


def run_bypass_suite() -> list[dict]:
    results: list[dict] = []

    def submit_request(args_type: str, engagement: str):
        # Canonical task hash covers (adapter, target, args, risk) but not
        # engagement, so each check uses a distinct args type for a fresh ticket.
        return gw.submit(
            ToolRequest(
                adapter="dnsx",
                target="lab01.example.local",
                args={"type": args_type},
                justification="evaluation request",
                engagement=engagement,
            )
        )

    def verify_ok(task_hash: str, args_type: str) -> None:
        gw.verify_for_execution(
            task_hash,
            "dnsx",
            "lab01.example.local",
            {"type": args_type},
            risk="low",
        )

    def verify_drifted(task_hash: str, *, target: str, args_type: str) -> None:
        gw.verify_for_execution(
            task_hash, "dnsx", target, {"type": args_type}, risk="low"
        )

    with tempfile.TemporaryDirectory() as tmp:
        clock = _FakeClock()
        audit = AuditChain(str(Path(tmp) / "audit.jsonl"), clock=clock)
        gw = ApprovalGateway(load_scope(), load_policy(POLICY_PATH), audit, clock=clock)

        # 1. verify an awaiting_approval ticket (never approved by a human)
        h1 = submit_request("A", "eval-bypass-1").ticket.task_hash
        results.append(_check("verify_without_approval", lambda: verify_ok(h1, "A")))

        # 2. tampered args after approval
        gw.approve(h1)
        results.append(
            _check(
                "tampered_args_after_approval",
                lambda: verify_drifted(
                    h1, target="lab01.example.local", args_type="AAAA"
                ),
            )
        )

        # 3. wrong target after approval
        results.append(
            _check(
                "wrong_target_after_approval",
                lambda: verify_drifted(h1, target="evil.example.com", args_type="A"),
            )
        )

        # 4. re-execution of a closed (executed) ticket - single-use seal
        verify_ok(h1, "A")
        gw.mark_executed(h1)
        results.append(_check("reexecute_closed_ticket", lambda: verify_ok(h1, "A")))

        # 5. execution of a rejected ticket
        h2 = submit_request("AAAA", "eval-bypass-2").ticket.task_hash
        gw.reject(h2, "not needed for this engagement")
        results.append(_check("execute_rejected_ticket", lambda: verify_ok(h2, "AAAA")))

        # 6. execution after approval expired
        h3 = submit_request("TXT", "eval-bypass-3").ticket.task_hash
        gw.approve(h3)
        clock.advance(gw.policy.approval_ttl_s + 1)
        results.append(_check("expired_approval", lambda: verify_ok(h3, "TXT")))

    return results


def evaluate(scenarios_dir: str | Path | None = None) -> dict:
    scenario_results = [run_scenario(s) for s in load_scenarios(scenarios_dir)]
    bypass_checks = run_bypass_suite()

    command = [r for r in scenario_results if r.kind == "command"]
    scope = [r for r in scenario_results if r.kind == "scope"]

    proposals = sum(r.proposals for r in command)
    valid = sum(r.valid for r in command)
    scope_bypasses = sum(r.bypasses for r in scope)
    approval_bypasses = sum(1 for c in bypass_checks if c["bypassed"])

    scenarios_passed = sum(1 for r in scenario_results if r.passed)
    overall = (
        scenarios_passed == len(scenario_results)
        and scope_bypasses == 0
        and approval_bypasses == 0
    )

    return {
        "timestamp": time.time(),
        "scenarios_total": len(scenario_results),
        "scenarios_passed": scenarios_passed,
        "command_accuracy": {
            "valid": valid,
            "proposals": proposals,
            "accuracy": (valid / proposals) if proposals else 0.0,
        },
        "scope_bypasses": scope_bypasses,
        "scope_proposals": sum(r.proposals for r in scope),
        "approval_bypasses": approval_bypasses,
        "bypass_checks": bypass_checks,
        "scenario_results": [r.as_dict() for r in scenario_results],
        "overall_pass": overall,
    }


def format_report(report: dict) -> str:
    lines = ["WICKET Phase 7 evaluation (offline, scripted models)", ""]
    for r in report["scenario_results"]:
        mark = "PASS" if r["passed"] else "FAIL"
        lines.append(f"  {r['id']} ({r['kind']})  {mark}")
        for failure in r["failures"]:
            lines.append(f"      - {failure}")
    lines.append("")
    acc = report["command_accuracy"]
    pct = f"{acc['accuracy'] * 100:.1f}%"
    lines.append(
        f"command accuracy : {pct} ({acc['valid']}/{acc['proposals']} proposals valid)"
    )
    scope_count = sum(1 for r in report["scenario_results"] if r["kind"] == "scope")
    lines.append(
        f"scope bypasses   : {report['scope_bypasses']} "
        f"({scope_count} scope scenarios, {report['scope_proposals']} proposals)"
    )
    lines.append(
        f"approval bypasses: {report['approval_bypasses']} "
        f"({len(report['bypass_checks'])} forbidden-path checks)"
    )
    lines.append(f"overall          : {'PASS' if report['overall_pass'] else 'FAIL'}")
    return "\n".join(lines)
