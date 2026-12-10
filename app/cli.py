"""Command-line entry point for WICKET.

Phase 1 commands (only implemented functionality is exposed -- no stubs):
  doctor      verify the environment (delegates to scripts/doctor.py logic)
  model       show verified model metadata
  ask         one-off question to the local model (chat)
  structured  demo of schema-validated structured output (Phase 2 primitive)
  benchmark   run the inference benchmark (delegates to scripts/benchmark.py)

Later phases will add: engagement, task, approve, report, kb commands.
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
        cfg.ollama.host, timeout=cfg.ollama.request_timeout_s,
        keep_alive=cfg.ollama.keep_alive,
    ) as client:
        iface = ModelInterface(client, cfg.ollama)
        verified = await iface.verify_model()
        print(verified.summary())
    return 0


async def cmd_ask(cfg, args) -> int:
    from core.model_interface import ModelInterface

    async with AsyncOllamaClient(
        cfg.ollama.host, timeout=cfg.ollama.request_timeout_s,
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
        cfg.ollama.host, timeout=cfg.ollama.request_timeout_s,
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wicket",
        description="WICKET - local, offline-first AI Red Team Operator (Phase 1 infrastructure)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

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
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
