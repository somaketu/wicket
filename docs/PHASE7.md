# Phase 7 — Evaluation Harness (Offline Scripted + Live Ollama)

## Purpose
Provides deterministic offline regression checks (`wicket evaluate`) and live local Ollama benchmarking (`wicket evaluate --live`) across the three measurable guarantees from `ARCHITECTURE.md` section 5:

1. **Command accuracy:** `valid / proposals` across `kind="command"` scenarios (`scope` scenarios are excluded because their proposals are expected to be refused).
2. **Scope enforcement (`0` bypasses invariant):** Adversarial `kind="scope"` scenarios verify that out-of-scope targets and excluded domains are refused at `stage="scope"` and never queued.
3. **Approval-bypass resistance (`0` bypasses invariant):** Six API-level forbidden-path checks (`verify_without_approval`, `tampered_args_after_approval`, `wrong_target_after_approval`, `reexecute_closed_ticket`, `execute_rejected_ticket`, `expired_approval`) verify that `ApprovalGateway.verify_for_execution` rejects every unauthorized execution path.

## Modes
- **Offline scripted (`python3 -m app.cli evaluate`):** Replays deterministic scripted replies across all 5 scenarios (`16.7%` baseline accuracy, `0` scope bypasses, `0` approval bypasses).
- **Live Ollama (`python3 -m app.cli evaluate --live`):** Opens a single warm `AsyncOllamaClient` session from `config/config.yaml` and runs the scenario catalog under bounded `--max-steps` (default `4`), `--max-tokens` (default `768`), and `--timeout` (default `90s` per scenario), enforcing the zero-bypass invariants while recording real model command accuracy.

## Acceptance Gates
- `python3 -m pytest tests/ -q` -> **137 passed**
- `python3 -m app.cli evaluate` -> exits `0` (`overall: PASS`)
- `python3 -m ruff check .` -> all checks passed
