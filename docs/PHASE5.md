# PHASE 5 — SQLite Storage & Specialist Agent Orchestration

Phase 5 connects `Foundation-Sec-8B-Reasoning` to the approval gateway (`agents/`)
and persists executed results + normalized findings in WAL-mode SQLite (`storage/`).
The core invariant remains intact: **the model only proposes; the human approves
and triggers execution**.

## What exists now

| Component | File | Job |
|---|---|---|
| Storage layer | `storage/db.py` | `WicketStore` (stdlib `sqlite3`, WAL mode, `foreign_keys=ON`, single-use `executions` PK + FK-linked `records`). |
| Agent contracts | `agents/schemas.py` | `ModelDecision` (untrusted LLM output), `StepOutcome` (trusted step result), `AgentSession`. |
| Live prompting | `agents/prompting.py` | Builds system prompt from `prompts/<specialist>.md` + live tool schemas from `integrations.registry`. |
| Specialist loop | `agents/specialist.py` | Parses JSON decisions, feeds repair/refusal/duplicate verdicts back to the model, pins 8K context budget. |
| Orchestrator | `agents/orchestrator.py` | Bounded loop (`max_steps=8`, `MAX_CONSECUTIVE_BROKEN=3`); never approves or executes. |
| Recon persona | `prompts/recon_specialist.md` | Operator-editable passive-first reconnaissance instructions and honesty constraints. |
| Gateway views | `security/gateway.py` | Public deep-copied `tickets()` and `find_ticket()` views (retires `PHASE2` limitation 5). |
| CLI commands | `app/cli.py` | `wicket run --specialist recon --goal "..."` + SQLite persistence in `wicket execute`. |

## Acceptance gates (all green)

- `python3 -m pytest tests/ -q` -> **94 passed** (66 prior + 4 storage + 18 agent/orchestrator + 6 ISSUE-024 duplicate-submission tests).
- `python3 -m ruff check .` -> **All checks passed**.
- `python3 -m app.cli run --help` -> `run` subcommand registered with `--specialist`, `--goal`, `--max-steps`, `--audit`.

## Known limitations

1. ~~**The model never sees execution results.**~~ RESOLVED in Phase 6: `agents/results.py` + `wicket run --continue` injects bounded, untrusted-framed SQLite observations once per executed ticket.
2. ~~**`AgentSession` is not persisted.**~~ RESOLVED in Phase 6: `WicketStore.save_session()` / `load_session()` persists transcripts, steps, and `delivered_hashes` in SQLite.
3. ~~**Pre-gateway agent failures are unaudited.**~~ RESOLVED: `SpecialistAgent` records bounded `agent_rejected` events (`stage="parse"` / `"request_schema"`, `raw_excerpt[:256]`) via `ApprovalGateway.record_agent_rejection()`.
4. **`recon` is the only specialist.** Multi-specialist routing and engagement reporting come later.
5. **Duplicate handling covers identical canonical task hashes only.** Two different proposals that produce the same operational effect (e.g. same target with different harmless args) are still separate tickets — the human remains the dedupe of last resort.
