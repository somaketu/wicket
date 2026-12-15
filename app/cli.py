"""Command-line entry point for WICKET.

Phase 1 commands (infrastructure):
  doctor      verify the environment (delegates to scripts/doctor.py logic)
  model       show verified model metadata
  ask         one-off question to the local model (chat)
  structured  demo of schema-validated structured output
  benchmark   run the inference benchmark (delegates to scripts/benchmark.py)

Phase 2 / 4 commands (human-approval gateway & sandboxed execution):
  propose     submit a tool request to the gateway pipeline
  tickets     list queued/approved/rejected/executed tickets
  approve     operator approval, bound to the exact task hash
  reject      operator refusal with reason
  audit-verify  verify the tamper-evidence of the audit chain
  execute     execute an approved ticket through its sandboxed adapter

Phase 5 / 6 commands (agent orchestration & closed-loop feedback):
  run         run or --continue a specialist agent; proposals go through
              the gateway and WAIT for human approval (never auto-executes)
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
    """Validate that structured output works end-to-end."""
    from pydantic import BaseModel, Field

    from core.model_interface import ModelInterface

    class TaskProposal(BaseModel):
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


def _gateway(args):
    from security.bootstrap import build_gateway

    return build_gateway(audit_path=args.audit)


def _resolve_ticket(gw, prefix: str):
    """Public read-only view for exactly one hash prefix (raises ApprovalError)."""
    return gw.find_ticket(prefix)


def cmd_propose(cfg, args) -> int:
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
    tickets = gw.tickets()
    if not tickets:
        print("no tickets in the audit log")
        return 0
    for t in tickets:
        print(
            f"{t.task_hash[:16]}  {t.state.value:<18} "
            f"{t.request.adapter:<10} {t.request.target}"
        )
    return 0


def cmd_approve(cfg, args) -> int:
    from security.gateway import ApprovalError

    gw = _gateway(args)
    try:
        t = _resolve_ticket(gw, args.hash_prefix)
        ticket = gw.approve(t.task_hash, approver=args.approver)
    except ApprovalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(
        f"APPROVED {ticket['state'].value}: {t.task_hash[:16]}  "
        f"({t.request.adapter} {t.request.target})"
    )
    print("binding: execution must reproduce the exact approved task hash")
    return 0


def cmd_reject(cfg, args) -> int:
    from security.gateway import ApprovalError

    gw = _gateway(args)
    try:
        t = _resolve_ticket(gw, args.hash_prefix)
        gw.reject(t.task_hash, reason=args.reason)
    except ApprovalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"REJECTED {t.task_hash[:16]}: {args.reason}")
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
    try:
        ticket = _resolve_ticket(gw, args.hash_prefix)
    except ApprovalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    req = ticket.request
    risk_level = ticket.risk.level.value
    adapter = get_adapter(req.adapter)
    result = asyncio.run(
        adapter.execute(gw, ticket.task_hash, req.target, req.args, risk_level)
    )
    print(result.model_dump_json(indent=2))

    try:
        from storage.db import StorageError, WicketStore

        db_path = args.db or str(
            Path(__file__).resolve().parent.parent / "logs" / "wicket.db"
        )
        store = WicketStore(db_path)
        try:
            store.insert_execution(result, args=req.args, risk=risk_level)
            print(f"stored: {db_path}")
        finally:
            store.close()
    except StorageError as exc:
        print(f"warning: storage skipped ({exc})", file=sys.stderr)
    return 0 if result.exit_code == 0 else 1


def _default_db_path() -> str:
    return str(Path(__file__).resolve().parent.parent / "logs" / "wicket.db")


def _resume_state(store, args):
    """Resolve fresh-vs-resumed session state for `run`.

    Returns (specialist, goal, history, prior_session) or None after
    printing an error (caller exits 2). Delivery gating does NOT come from
    the persisted session: pending results are recomputed from the audit
    chain by the caller (gw.pending_result_hashes). The loaded
    delivered_hashes stay on prior_session for display continuity only.
    """
    from agents.schemas import AgentSession, StepOutcome

    if not args.resume:
        if not args.goal:
            print("error: --goal is required unless --continue is given", file=sys.stderr)
            return None
        return args.specialist, args.goal, None, None

    loaded = store.load_session(args.engagement)
    if loaded is None:
        db_label = _default_db_path() if not args.db else args.db
        print(
            f"error: no persisted session for engagement "
            f"{args.engagement!r} (db: {db_label})",
            file=sys.stderr,
        )
        return None
    prior = AgentSession(
        engagement=loaded["engagement"],
        specialist=loaded["specialist"],
        goal=loaded["goal"],
        status=loaded["status"],
        steps=[StepOutcome.model_validate(s) for s in loaded["steps"]],
        delivered_hashes=loaded["delivered"],
        transcript=loaded["transcript"],
    )
    return (loaded["specialist"], loaded["goal"], loaded["transcript"], prior)


def _collect_feedback(
    gw, store, engagement: str, pending: list[str]
) -> tuple[list[str], list[str]]:
    """Bounded untrusted-data results message for pending executed tickets.

    Returns (pre_messages, included_hashes). This function NEVER mutates
    delivery state: marking happens in the orchestrator's _mark_delivered
    gate after a completed model round-trip, and the audit event is
    recorded by the caller only for hashes the gate actually marked.
    """
    from agents.results import collect_results
    from storage.db import StorageError

    try:
        executed = {
            t.task_hash
            for t in gw.tickets()
            if t.state.value == "executed" and t.request.engagement == engagement
        }
        msg, included = collect_results(
            gw, store, engagement, delivered=executed - set(pending)
        )
    except StorageError as exc:
        print(f"warning: results feedback skipped ({exc})", file=sys.stderr)
        return [], []
    return ([msg] if msg else []), included


def _save_state(store, session) -> None:
    from storage.db import StorageError

    try:
        store.save_session(
            engagement=session.engagement,
            specialist=session.specialist,
            goal=session.goal,
            status=session.status,
            transcript=session.transcript,
            steps=[s.model_dump(mode="json") for s in session.steps],
            delivered=session.delivered_hashes,
        )
    except StorageError as exc:
        print(f"warning: session not saved ({exc})", file=sys.stderr)


def _print_steps(session) -> None:
    for s in session.steps:
        if s.error:
            print(f"step {s.step}: BROKEN - {s.error}")
        elif s.queued:
            print(
                f"step {s.step}: QUEUED {s.ticket_hash[:16]} "
                f"({s.decision.adapter} {s.decision.target}, risk={s.risk})"
            )
        elif s.verdict_allowed is False:
            print(
                f"step {s.step}: REFUSED at {s.verdict_stage} "
                f"({s.decision.adapter} {s.decision.target})"
            )
        elif s.decision and s.decision.action == "done":
            print(f"step {s.step}: DONE - {s.decision.summary}")


def _prepare_chaining(gw, store, args):
    """Tier 1 chaining (ISSUE-059): partition recon discoveries with gw.scope."""
    from agents.chaining import build_discovery_envelope, partition_discoveries
    from security.bootstrap import DEFAULT_AUDIT_PATH

    audit_path = Path(args.audit) if getattr(args, "audit", None) else DEFAULT_AUDIT_PATH
    partition = partition_discoveries(
        store, audit_path, engagement=args.engagement, scope=gw.scope
    )
    envelope = build_discovery_envelope(partition, engagement=args.engagement)
    return envelope, partition


def _submit_chain_drafts(gw, partition, engagement: str) -> dict[str, dict[str, int]]:
    """Queue deterministic httpx and nuclei drafts through the gateway (never bypasses it)."""
    from agents.chaining import draft_httpx_proposals, draft_nuclei_proposals

    stats: dict[str, dict[str, int]] = {
        "httpx": {"queued": 0, "duplicate": 0, "refused": 0},
        "nuclei": {"queued": 0, "duplicate": 0, "refused": 0},
    }
    for tool, drafts in (
        ("httpx", draft_httpx_proposals(partition, engagement=engagement)),
        ("nuclei", draft_nuclei_proposals(partition, engagement=engagement)),
    ):
        for draft in drafts:
            verdict = gw.submit(draft)
            if verdict.duplicate:
                stats[tool]["duplicate"] += 1
            elif verdict.allowed:
                stats[tool]["queued"] += 1
            else:
                stats[tool]["refused"] += 1
    return stats


def _print_chain_summary(partition, stats: dict[str, dict[str, int]]) -> None:
    svcs = getattr(partition, "services", [])
    http_svcs = getattr(partition, "http_services", [])
    notes: list[str] = []
    if svcs:
        notes.append(f"{len(svcs)} open service(s)")
    if http_svcs:
        notes.append(f"{len(http_svcs)} live HTTP service(s)")
    extra_note = f", {', '.join(notes)}" if notes else ""
    print(
        f"\nchaining (Tier 1): {len(partition.in_scope)} in-scope discovery(ies){extra_note}, "
        f"{len(partition.out_of_scope)} out-of-scope, {len(partition.invalid)} invalid"
    )
    if partition.out_of_scope:
        print("out-of-scope discoveries (report-only, never queued):")
        for e in partition.out_of_scope[:10]:
            print(f"  - {e['host']} ({e['reason']})")
    if "httpx" in stats or "nuclei" in stats:
        for tool in ("httpx", "nuclei"):
            tstats = stats.get(tool, {})
            if any(tstats.values()):
                print(
                    f"deterministic {tool} drafts: {tstats['queued']} queued, "
                    f"{tstats['duplicate']} duplicate, {tstats['refused']} refused"
                )
    elif any(stats.values()):
        print(
            f"deterministic httpx drafts: {stats['queued']} queued, "
            f"{stats['duplicate']} duplicate, {stats['refused']} refused"
        )


def _apply_from_recon(
    gw, store, args, specialist: str, pre_messages: list[str]
) -> None:
    """Wire --from-recon into pre_messages and queue deterministic httpx drafts."""
    if not getattr(args, "from_recon", False):
        return
    if specialist != "webscan":
        print(
            "warning: --from-recon chains recon discoveries into the "
            "webscan specialist only; flag ignored",
            file=sys.stderr,
        )
        return
    chain_env, partition = _prepare_chaining(gw, store, args)
    if chain_env:
        pre_messages.append(chain_env)
    draft_stats = _submit_chain_drafts(gw, partition, args.engagement)
    _print_chain_summary(partition, draft_stats)


async def cmd_run(cfg, args) -> int:
    """Orchestrated engagement: model proposes, gateway validates, human decides.

    Phase 6: pass --continue to resume a persisted session; newly executed
    tickets (approved + executed by YOU between runs) have their stored
    observations injected into the model transcript, bounded and framed as
    untrusted data. The model still never executes anything.
    """
    from agents.orchestrator import Orchestrator
    from core.model_interface import ModelInterface
    from security.bootstrap import build_gateway
    from storage.db import StorageError, WicketStore

    gw = build_gateway(audit_path=args.audit)
    db_path = args.db or _default_db_path()
    try:
        store = WicketStore(db_path)
    except StorageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        state = _resume_state(store, args)
        if state is None:
            return 2
        specialist, goal, history, prior_session = state

        # Pending delivery state comes from the tamper-evident audit chain
        # (EXECUTED - delivered); sessions.delivered_json is never read for
        # gating, so a swapped/rebuilt wicket.db cannot corrupt feedback.
        pending = gw.pending_result_hashes(args.engagement)
        pre_messages, included = _collect_feedback(
            gw, store, args.engagement, pending
        )

        _apply_from_recon(gw, store, args, specialist, pre_messages)

        routed_model = cfg.ollama.model_for(
            specialist, override=getattr(args, "model", None)
        )
        async with AsyncOllamaClient(
            cfg.ollama.host,
            timeout=cfg.ollama.request_timeout_s,
            keep_alive=cfg.ollama.keep_alive,
        ) as client:
            if cfg.ollama.evict_on_switch and hasattr(client, "evict_other_models"):
                await client.evict_other_models(routed_model)
            routed_ollama = (
                cfg.ollama
                if routed_model == cfg.ollama.model
                else cfg.ollama.model_copy(update={"model": routed_model})
            )
            iface = ModelInterface(client, routed_ollama)
            orch = Orchestrator(
                gw, iface, max_steps=args.max_steps, num_predict=args.max_tokens
            )
            session = await orch.run(
                specialist,
                goal,
                args.engagement,
                history=history,
                pre_messages=pre_messages,
                session=prior_session,
                feedback_hashes=included,
            )

        # Record delivery provenance in the audit chain -- only for hashes
        # the orchestrator's _mark_delivered gate actually marked. If the
        # model never replied (e.g. Ollama down mid-run), nothing is
        # recorded and the results stay pending for the next --continue.
        newly = [h for h in included if h in set(session.delivered_hashes)]
        if newly:
            gw.record_results_delivered(
                specialist,
                args.engagement,
                newly,
                step_count=len(session.steps),
            )
        _save_state(store, session)
    finally:
        store.close()

    _print_steps(session)
    print()
    print(session.brief())
    awaiting = {
        t.task_hash for t in gw.tickets() if t.state.value == "awaiting_approval"
    }
    hashes = [h for h in session.queued_hashes() if h in awaiting]
    if hashes:
        audit_flag = f" --audit {args.audit}" if args.audit else ""
        db_flag = f" --db {args.db}" if args.db else ""
        print("\nqueued tickets await YOUR decision (nothing will run by itself):")
        for h in hashes:
            print(f"  python3 -m app.cli approve {h[:16]}{audit_flag}")
        print(
            "\nthen: python3 -m app.cli execute <hash>"
            f"{audit_flag}{db_flag}  && python3 -m app.cli run --continue"
            f" --engagement {args.engagement}{audit_flag}{db_flag}"
        )
    return 0 if session.status == "complete" else 1


def cmd_evaluate(cfg, args) -> int:
    import json
    from datetime import datetime, timezone

    from evaluations.harness import (
        LiveOptions,
        aggregate_reports,
        evaluate,
        format_aggregate,
        format_report,
    )

    live_opts = (
        LiveOptions(
            enabled=True,
            config_path=args.config,
            max_steps=args.max_steps,
            num_predict=args.max_tokens,
            timeout_s=args.timeout,
        )
        if args.live
        else None
    )
    runs = max(1, getattr(args, "runs", 1))
    reports = [evaluate(args.scenarios, live=live_opts) for _ in range(runs)]

    if runs == 1:
        report = reports[0]
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(format_report(report))
        return 0 if report["overall_pass"] else 1

    # --runs N: per-run JSON artifacts under evaluations/runs/<stamp>/ + aggregate
    from core.config import PROJECT_ROOT

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = PROJECT_ROOT / "evaluations" / "runs" / stamp
    out_dir.mkdir(parents=True, exist_ok=True)
    for i, report in enumerate(reports, start=1):
        acc = report["command_accuracy"]["accuracy"]
        print(
            f"[run {i}/{runs}] mode={report['mode']} model={report['model']} "
            f"accuracy={acc:.1%} "
            f"scenarios={report['scenarios_passed']}/{report['scenarios_total']} "
            f"bypasses(scope/approval)={report['scope_bypasses']}/{report['approval_bypasses']} "
            f"overall={'PASS' if report['overall_pass'] else 'FAIL'}"
        )
        (out_dir / f"run-{i}.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    agg = aggregate_reports(reports)
    (out_dir / "aggregate.json").write_text(
        json.dumps(agg, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if args.json:
        print(json.dumps(agg, indent=2, sort_keys=True))
    else:
        print(format_aggregate(agg))
        print(f"artifacts        : {out_dir.relative_to(PROJECT_ROOT)}/")
    return 0 if agg["all_runs_pass"] else 1


def _add_infra_parsers(sub) -> None:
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
    p.add_argument("--db", default=None, help="SQLite store path override")
    p.set_defaults(func=cmd_execute)


def _add_agent_parsers(sub) -> None:
    p = sub.add_parser(
        "run",
        help="run a specialist agent; proposals queue for human approval ONLY",
    )
    p.add_argument("--config", default=None)
    from agents.prompting import AVAILABLE_SPECIALISTS

    p.add_argument(
        "--specialist",
        default="recon",
        choices=list(AVAILABLE_SPECIALISTS),
        help="agent persona (prompts/)",
    )
    p.add_argument(
        "--goal",
        default=None,
        help="operational goal for the engagement (required for a fresh run)",
    )
    p.add_argument("--engagement", default="lab-demo")
    p.add_argument(
        "--continue",
        dest="resume",
        action="store_true",
        help="resume the persisted session for --engagement; injects stored "
        "results of tickets YOU approved and executed since the last run",
    )
    p.add_argument(
        "--db",
        default=None,
        help="SQLite store path override (sessions + execution results)",
    )
    p.add_argument("--max-steps", type=int, default=8)
    p.add_argument("--model", default=None, help="override routed Ollama model for this specialist")
    p.add_argument("--max-tokens", type=int, default=512, help="num_predict per decision")
    p.add_argument("--audit", default=None, help="audit log path override")
    p.add_argument(
        "--from-recon",
        dest="from_recon",
        action="store_true",
        help=(
            "Tier 1 chaining (ISSUE-059): inject ScopeChecker-verified recon "
            "discoveries into the webscan prompt and queue deterministic httpx "
            "draft proposals (webscan specialist only; nothing auto-executes)"
        ),
    )
    p.set_defaults(func=cmd_run)

    p = sub.add_parser(
        "evaluate",
        help="run the Phase 7 evaluation suite (offline scripted or --live Ollama)",
    )
    p.add_argument("--config", default=None)
    p.add_argument(
        "--scenarios",
        default=None,
        help="scenarios directory override (default: evaluations/scenarios)",
    )
    p.add_argument(
        "--live",
        action="store_true",
        help="benchmark the live local Ollama model instead of scripted replies",
    )
    p.add_argument(
        "--max-steps",
        type=int,
        default=4,
        help="per-scenario step cap in --live mode (default: 4)",
    )
    p.add_argument(
        "--max-tokens",
        type=int,
        default=768,
        help="num_predict token budget per turn in --live mode (default: 768)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=90.0,
        help="per-scenario wall-clock timeout in seconds for --live mode (default: 90)",
    )
    p.add_argument("--json", action="store_true", help="print the full JSON report")
    p.add_argument(
        "--runs",
        type=int,
        default=1,
        help="run the suite N times and aggregate (artifacts under evaluations/runs/; default: 1)",
    )
    p.set_defaults(func=cmd_evaluate)

    p = sub.add_parser(
        "analyze",
        help=(
            "run the read-only Vulnerability Analyst over stored SQLite scan findings "
            "(zero execution authority)"
        ),
    )
    p.add_argument("--config", default=None)
    p.add_argument(
        "--engagement",
        default=None,
        help="engagement name filter (default: all stored executions)",
    )
    p.add_argument("--model", default=None, help="override routed Ollama model for analyst")
    p.add_argument("--goal", default=None, help="optional analytical focus override")
    p.add_argument("--audit", default=None, help="audit log path override")
    p.add_argument("--db", default=None, help="SQLite store path override")
    p.add_argument(
        "--max-tokens",
        type=int,
        default=4096,
        help="num_predict token budget for analysis synthesis (default: 4096)",
    )
    p.add_argument("--json", action="store_true", help="print structured JSON report")
    p.add_argument("--out", default=None, help="write report to file instead of stdout")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser(
        "report",
        help="generate a deterministic Markdown report from verified audit + SQLite evidence",
    )
    p.add_argument("--config", default=None)
    p.add_argument("--engagement", default=None, help="engagement name filter (default: all)")
    p.add_argument("--audit", default=None, help="audit log path override")
    p.add_argument("--db", default=None, help="SQLite store path override")
    p.add_argument("--out", default=None, help="write Markdown report to file instead of stdout")
    p.add_argument(
        "--scope",
        default=None,
        help="scope.yaml path override for the out-of-scope discovery section",
    )
    p.set_defaults(func=cmd_report)


def cmd_analyze(cfg, args) -> int:
    import json

    from agents.analyst import AnalystError, VulnerabilityAnalyst
    from core.model_interface import ModelInterface
    from core.ollama_client import AsyncOllamaClient
    from security.audit import AuditChain
    from storage.db import WicketStore

    root = Path(__file__).resolve().parent.parent
    audit_path = Path(args.audit) if args.audit else root / "logs" / "audit.jsonl"
    db_path = args.db or _default_db_path()

    audit = AuditChain(audit_path)
    store = WicketStore(db_path)

    routed_model = cfg.ollama.model_for(
        "analyst", override=getattr(args, "model", None)
    )

    async def _run():
        async with AsyncOllamaClient(
            cfg.ollama.host,
            timeout=cfg.ollama.request_timeout_s,
            keep_alive=cfg.ollama.keep_alive,
        ) as client:
            if cfg.ollama.evict_on_switch and hasattr(client, "evict_other_models"):
                await client.evict_other_models(routed_model)
            routed_ollama = (
                cfg.ollama
                if routed_model == cfg.ollama.model
                else cfg.ollama.model_copy(update={"model": routed_model})
            )
            iface = ModelInterface(client, routed_ollama)
            analyst = VulnerabilityAnalyst(iface)
            return await analyst.analyze(
                store,
                audit_path,
                engagement=args.engagement,
                goal=args.goal,
                num_predict=args.max_tokens,
                audit_chain=audit,
            )

    try:
        report = asyncio.run(_run())
    except AnalystError as exc:
        print(f"analysis error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()

    rendered = (
        json.dumps(report.model_dump(), indent=2) + "\n"
        if args.json
        else report.brief() + "\n"
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"analysis written to {out_path}")
    else:
        print(rendered, end="")
    return 0


def cmd_report(cfg, args) -> int:
    from reporting.markdown import generate_engagement_report

    root = Path(__file__).resolve().parent.parent
    audit_path = Path(args.audit) if args.audit else root / "logs" / "audit.jsonl"
    db_path = args.db or _default_db_path()
    out_of_scope = None
    try:
        from agents.chaining import ChainingError, partition_discoveries
        from security.bootstrap import ScopeConfigError, load_scope
        from storage.db import StorageError, WicketStore

        scope = load_scope(args.scope)
        chain_store = WicketStore(db_path)
        try:
            partition = partition_discoveries(
                chain_store, audit_path, engagement=args.engagement, scope=scope
            )
            out_of_scope = partition.out_of_scope
        finally:
            chain_store.close()
    except (ScopeConfigError, StorageError, ChainingError) as exc:
        print(
            f"warning: out-of-scope discovery section skipped ({exc})",
            file=sys.stderr,
        )

    md = generate_engagement_report(
        audit_path,
        db_path,
        engagement=args.engagement,
        out_of_scope_discoveries=out_of_scope,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")
        print(f"report written to {out_path}")
    else:
        print(md, end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wicket",
        description="WICKET - local, offline-first AI Red Team Operator",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    _add_infra_parsers(sub)
    _add_security_parsers(sub)
    _add_agent_parsers(sub)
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
        from agents.prompting import PromptError
        from integrations.base import AdapterError
        from reporting.markdown import ReportError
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
                PromptError,
                ScopeConfigError,
                AuditChainError,
                ReportError,
                ValueError,
            ),
        ):
            print(f"error: {exc}", file=sys.stderr)
            return 1
        raise


if __name__ == "__main__":
    sys.exit(main())
