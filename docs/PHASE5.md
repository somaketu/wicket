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
| Specialist loop | `agents/specialist.py` | Parses JSON decisions, feeds repair/refusal verdicts back to the model, pins 8K context budget. |
| Orchestrator | `agents/orchestrator.py` | Bounded loop (`max_steps=8`, `MAX_CONSECUTIVE_BROKEN=3`); never approves or executes. |
| Recon persona | `prompts/recon_specialist.md` | Operator-editable passive-first reconnaissance instructions and honesty constraints. |
| Gateway views | `security/gateway.py` | Public deep-copied `tickets()` and `find_ticket()` views (retires `PHASE2` limitation 5). |
| CLI commands | `app/cli.py` | `wicket run --specialist recon --goal "..."` + SQLite persistence in `wicket execute`. |

## Acceptance gates (all green)

- `python3 -m pytest tests/ -q` -> **85 passed** (66 prior + 4 storage + 15 agent/orchestrator tests).
- `python3 -m ruff check .` -> **All checks passed**.
- `python3 -m app.cli run --help` -> `run` subcommand registered with `--specialist`, `--goal`, `--max-steps`, `--audit`.
