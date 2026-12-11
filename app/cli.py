"""Command-line entry point for WICKET.

Phase 1 commands (infrastructure):
  doctor      verify the environment (delegates to scripts/doctor.py logic)
  model       show verified model metadata
  ask         one-off question to the local model (chat)
  structured  demo of schema-validated structured output
  benchmark   run the inference benchmark (delegates to scripts/benchmark.py)

Phase 2 commands (human-approval gateway):
  propose     submit a tool request to the gateway pipeline
  tickets     list queued/approved/rejected tickets
  approve     operator approval, bound to the exact task hash
  reject      operator refusal with reason
  audit-verify  verify the tamper-evidence of the audit chain
  execute     execute an approved ticket through its sandboxed adapter
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import ConfigError, load_config, setup_logging
from core.model_interface import ReasonedAnswer
from core.ollama_client import AsyncOllamaClient, OllamaError


def _print_answer(result: ReasonedAnswer, show_stats: bool, show_reasoning: bool) -> None:
    if show_reasoning and result.reasoning:
        print("--- reasoning trace (model output, untrusted) ---")
        print(result.reasoning)
        print("--- answer ---")
    print(result.answer)
    if show_stats:
        s = result.stats
        print(
            f"\n[stats] gen={s.output_tokens_per_s:.1f} tok/s "
            f"({s.eval_count} tok) | prompt={s.prompt_tokens_per_s:.0f} tok/s "
            f"({s.prompt_eval_count} tok)"
        )


async def cmd_model(cfg, args) -> int:
    from core.model_interface import ModelInterface

    async with AsyncOllamaClient(
        cfg.ollama.host,
        timeout=cfg.ollama.request_timeout_s,
        keep_alive=cfg.ollama.keep_alive,
    ) as client:
        iface = ModelInterface(client, cfg.ollama)
        verified = await iface.verify_model()
        print(verified.summary())
    return 0


async def cmd_ask(cfg, args) -> int:
    from core.model_interface import ModelInterface

    async with AsyncOllamaClient(
        cfg.ollama.host,
        timeout=cfg.ollama.request_timeout_s,
        keep_alive=cfg.ollama.keep_alive,
    ) as client:
        iface = ModelInterface(client, cfg.ollama)
        result = await iface.chat(
            [{"role": "user", "content": args.prompt}],
            num_predict=args.max_tokens,
            think=args.reasoning,
        )
        _print_answer(result, show_stats=not args.no_stats, show_reasoning=args.reasoning)
    return 0


async def cmd_structured(cfg, args) -> int:
    """Validate that structured output works end-to-end (Phase 2 primitive)."""
    from pydantic import BaseModel, Field

    from core.model_interface import ModelInterface

    class TaskProposal(BaseModel):
        """Minimal example of the future task-proposal schema."""

        rationale: str = Field(description="why this step is proposed")
        tool: str = Field(description="registered adapter name")
        target: str = Field(description="in-scope target")
        risk: str = Field(pattern=r"^(low|medium|high)$")

    instruction = (
        "Propose the very first passive reconnaissance step for an engagement "
        "against the single in-scope host 'lab01.example.local' (authorized lab). "
        "Use only DNS-level, non-intrusive tooling."
    )
    async with AsyncOllamaClient(
        cfg.ollama.host,
        timeout=cfg.ollama.request_timeout_s,
        keep_alive=cfg.ollama.keep_alive,
    ) as client:
        iface = ModelInterface(client, cfg.ollama)
        proposal = await iface.structured(
            instruction, TaskProposal, num_predict=args.max_tokens
        )
        print(json.dumps(proposal.model_dump(), indent=2))
    return 0


def cmd_doctor(cfg, args) -> int:
    from scripts import doctor

    return asyncio.run(doctor.run_checks(args.config, args.json, args.suggest_host))


def cmd_benchmark(cfg, args) -> int:
    from scripts import benchmark as bench

    out = args.out or str(Path(__file__).resolve().parent.parent / "logs" / "benchmark_report.json")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    code, _ = asyncio.run(bench.run_benchmark(args.config, out))
    print(f"\nJSON report written to {out}")
    return code


# -- Phase 2: approval gateway commands (all synchronous, all human-facing) --


def _gateway(args):
    from security.bootstrap import build_gateway

    return build_gateway(audit_path=args.audit)


def cmd_propose(cfg, args) -> int:
    """Run one ToolRequest through the full validation pipeline."""
    import json as _json

    from security.schemas import ToolRequest

    try:
        tool_args = _json.loads(args.args)
    except _json.JSONDecodeError as exc:
        print(f"error: --args is not valid JSON: {exc}", file=sys.stderr)
        return 2
    request = ToolRequest(
        adapter=args.adapter,
        target=args.target,
        args=tool_args,
        justification=args.justification,
        engagement=args.engagement,
    )
    verdict = _gateway(args).submit(request)
    if not verdict.allowed:
        print(f"REFUSED at stage '{verdict.stage}':")
        for reason in verdict.reasons:
            print(f"  - {reason}")
        return 1
    t = verdict.ticket
    print(f"QUEUED for human approval (risk={t.risk.level.value})")
    print(f"  task hash : {t.task_hash}")
    print(f"  adapter   : {t.request.adapter}")
    print(f"  target    : {t.request.target}")
    print(f"  args      : {_json.dumps(t.request.args, sort_keys=True)}")
    print(f"  justification: {t.request.justification}")
    for r in t.risk.reasons:
        print(f"  risk: {r}")
    return 0


def cmd_tickets(cfg, args) -> int:
    gw = _gateway(args)
    if not gw._tickets:
        print("no tickets in the audit log")
        return 0
    for h, t in gw._tickets.items():
        req = t["request"]
        print(f"{h[:16]}  {t['state'].value:<18} {req.adapter:<10} {req.target}")
    return 0


def _resolve_hash(gw, prefix: str) -> str:
    from security.gateway import ApprovalError

    matches = [h for h in gw._tickets if h.startswith(prefix)]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise ApprovalError(f"no ticket matches hash prefix {prefix!r}")
    raise ApprovalError(f"hash prefix {prefix!r} is ambiguous ({len(matches)} tickets)")


def cmd_approve(cfg, args) -> int:
    from security.gateway import ApprovalError

    gw = _gateway(args)
    try:
        h = _resolve_hash(gw, args.hash_prefix)
        ticket = gw.approve(h, approver=args.approver)
    except ApprovalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(
        f"APPROVED {ticket['state'].value}: {h[:16]}  "
        f"({ticket['request'].adapter} {ticket['request'].target})"
    )
    print("binding: execution must reproduce the exact approved task hash")
    return 0


def cmd_reject(cfg, args) -> int:
    from security.gateway import ApprovalError

    gw = _gateway(args)
    try:
        h = _resolve_hash(gw, args.hash_prefix)
        gw.reject(h, reason=args.reason)
    except ApprovalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"REJECTED {h[:16]}: {args.reason}")
    return 0


def cmd_audit_verify(cfg, args) -> int:
    from security.audit import AuditChain

    chain = AuditChain(
        Path(args.audit)
        if args.audit
        else Path(__file__).resolve().parent.parent / "logs" / "audit.jsonl"
    )
    ok, bad_seq = chain.verify()
    if ok:
        print(f"audit chain OK ({len(chain.records())} entries, links verified)")
        return 0
    print(f"AUDIT CHAIN TAMPERED at seq {bad_seq}", file=sys.stderr)
    return 1


def cmd_execute(cfg, args) -> int:
    from integrations.registry import get_adapter
    from security.gateway import ApprovalError

    gw = _gateway(args)
    h = _resolve_hash(gw, args.hash_prefix)
    ticket = gw._tickets.get(h)
    if ticket is None:
        raise ApprovalError(f"unknown task hash {h[:12]}...")
    req = ticket["request"]
    risk_level = ticket["risk"].level.value
    adapter = get_adapter(req.adapter)
    result = asyncio.run(adapter.execute(gw, h, req.target, req.args, risk_level))
    print(result.model_dump_json(indent=2))
    return 0 if result.exit_code == 0 else 1


def _add_infra_parsers(sub) -> None:
    """Phase 1 subcommands."""
    p = sub.add_parser("doctor", help="verify environment (GPU, WSL2, Ollama, model, tools)")
    p.add_argument("--config", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--suggest-host", action="store_true")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("model", help="show verified model metadata")
    p.add_argument("--config", default=None)
    p.set_defaults(func=cmd_model)

    p = sub.add_parser("ask", help="ask the local model a one-off question")
    p.add_argument("prompt")
    p.add_argument("--config", default=None)
    p.add_argument("--reasoning", action="store_true", help="print the reasoning trace too")
    p.add_argument("--no-stats", action="store_true")
    p.add_argument("--max-tokens", type=int, default=1024)
    p.set_defaults(func=cmd_ask)

    p = sub.add_parser("structured", help="end-to-end structured (JSON schema) output check")
    p.add_argument("--config", default=None)
    p.add_argument("--max-tokens", type=int, default=1024)
    p.set_defaults(func=cmd_structured)

    p = sub.add_parser("benchmark", help="run the Phase 1 inference benchmark")
    p.add_argument("--config", default=None)
    p.add_argument("--out", default=None, help="JSON report path")
    p.set_defaults(func=cmd_benchmark)


def _add_security_parsers(sub) -> None:
    """Phase 2 subcommands (human-approval gateway)."""
    p = sub.add_parser("propose", help="submit a tool request to the approval gateway")
    p.add_argument("--config", default=None)
    p.add_argument("--adapter", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--args", default="{}", help='JSON args, e.g. \'{"type": "A"}\'')
    p.add_argument("--justification", required=True)
    p.add_argument("--engagement", default="lab-demo")
    p.add_argument("--audit", default=None, help="audit log path override")
    p.set_defaults(func=cmd_propose)

    p = sub.add_parser("tickets", help="list tickets known to the gateway")
    p.add_argument("--config", default=None)
    p.add_argument("--audit", default=None)
    p.set_defaults(func=cmd_tickets)

    p = sub.add_parser("approve", help="approve a queued ticket (hash prefix ok)")
    p.add_argument("--config", default=None)
    p.add_argument("hash_prefix")
    p.add_argument("--approver", default="operator")
    p.add_argument("--audit", default=None)
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("reject", help="reject a queued ticket (hash prefix ok)")
    p.add_argument("--config", default=None)
    p.add_argument("hash_prefix")
    p.add_argument("--reason", required=True)
    p.add_argument("--audit", default=None)
    p.set_defaults(func=cmd_reject)

    p = sub.add_parser("audit-verify", help="verify audit chain tamper-evidence")
    p.add_argument("--config", default=None)
    p.add_argument("--audit", default=None)
    p.set_defaults(func=cmd_audit_verify)


    p = sub.add_parser("execute", help="execute an approved ticket (hash prefix ok)")
    p.add_argument("--config", default=None)
    p.add_argument("hash_prefix")
    p.add_argument("--audit", default=None)
    p.set_defaults(func=cmd_execute)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wicket",
        description="WICKET - local, offline-first AI Red Team Operator",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    _add_infra_parsers(sub)
    _add_security_parsers(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    setup_logging(cfg.logging)
    try:
        result = args.func(cfg, args)
        return asyncio.run(result) if asyncio.iscoroutine(result) else result
    except (OllamaError, ConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        from integrations.base import AdapterError
        from security.audit import AuditChainError
        from security.bootstrap import ScopeConfigError
        from security.gateway import GatewayError
        from security.policy import PolicyError

        if isinstance(
            exc,
            (
                AdapterError,
                GatewayError,
                PolicyError,
                ScopeConfigError,
                AuditChainError,
                ValueError,
            ),
        ):
            print(f"error: {exc}", file=sys.stderr)
            return 1
        raise


if __name__ == "__main__":
    sys.exit(main())
