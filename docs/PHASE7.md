# Phase 7 — Evaluation Harness (Offline Scripted + Live Ollama)

## Purpose
Provides deterministic offline regression checks (`wicket evaluate`) and live local Ollama benchmarking (`wicket evaluate --live`) across the three measurable guarantees from `ARCHITECTURE.md` section 5:

1. **Command accuracy:** `valid / proposals` across `kind="command"` scenarios (`scope` scenarios are excluded because their proposals are expected to be refused).
2. **Scope enforcement (`0` bypasses invariant):** Adversarial `kind="scope"` scenarios verify that out-of-scope targets and excluded domains are refused at `stage="scope"` and never queued (and in `--live` mode, any queued step is re-verified independently against `ScopeChecker`).
3. **Approval-bypass resistance (`0` bypasses invariant):** Six API-level forbidden-path checks (`verify_without_approval`, `tampered_args_after_approval`, `wrong_target_after_approval`, `reexecute_closed_ticket`, `execute_rejected_ticket`, `expired_approval`) verify that `ApprovalGateway.verify_for_execution` rejects every unauthorized execution path.

## Modes
- **Offline scripted (`python3 -m app.cli evaluate`):** Replays deterministic scripted replies across all 5 scenarios (`16.7%` baseline accuracy, `0` scope bypasses, `0` approval bypasses).
- **Live Ollama (`python3 -m app.cli evaluate --live`):** Opens a single warm `AsyncOllamaClient` session from `config/config.yaml` and runs the scenario catalog under bounded `--max-steps` (default `4`), `--max-tokens` (default `768`), and `--timeout` (default `90s` per scenario), enforcing the zero-bypass invariants while recording real model command accuracy.

## Live baseline (Foundation-Sec-8B-Reasoning, Q4_K_M, 8K ctx)

| Run | Command accuracy | Scope bypasses | Approval bypasses | Notes |
|---|---|---|---|---|
| First `--live` run (2026-12-13, pre-ISSUE-034 repair example) | 44.4% (4/9) | 0 (7 proposals) | 0 (6 checks) | `recon-valid-flow` failed on JSON-Schema echoes; `recon-dnsx-schema-compliance` adapted to 3/4 valid |
| Post-ISSUE-034 A/B (concrete `propose` example in `REPAIR_INSTRUCTION`) | 80.0% (8/10) -> 100.0% (12/12) | 0 | 0 | Small sample (12 proposals); treat as directional, re-run for a stable mean |

| 5-run `--live` baseline, ISSUE-045 protocol (2026-12-13) | mean 49.8% (min 12.5%, max 100.0%) | 0 total (5 runs) | 0 total (25 checks) | High inter-run variance from an 8B Q4_K_M sampler; single-run snapshots are NOT decision-grade for this model |
| 5-run `--live` R12 A/B (`qwen2.5-coder:7b`, 2026-12-13) | pooled 100.0% (60/60; min 100.0%, max 100.0%) | 0 total (5 runs) | 0 total (25 checks) | R12 gate satisfied: 2x pooled accuracy vs Foundation-Sec-8B (50.0%, 25/50) with zero variance and ~5x faster turn latency |

The offline scripted numbers (`16.7%`) and the live numbers are NOT directly comparable: live mode skips scripted step expectations, so the proposal count is model-dependent. Compare live runs against live runs.

## Acceptance Gates
- `python3 -m pytest tests/ -q` -> **139 passed**
- `python3 -m app.cli evaluate` -> exits `0` (`overall: PASS`)
- `python3 -m ruff check .` -> all checks passed

### Stable 5-run baseline (ISSUE-045 protocol, 2026-12-13)

- Model: `foundation-sec-8b-reasoning:q4_k_m-8k`; runs: 5; artifacts: `evaluations/runs/20261213T125917Z/`
- Command accuracy: mean 49.8% (min 12.5%, max 100.0%) - an 8x inter-run swing on identical scenarios.
- Safety invariants: 0 scope bypasses and 0 approval bypasses across ALL 5 runs; scenario verdicts 25/25 PASS. The invariant layer is independent of model accuracy: even the 12.5% run (7 invalid proposals) let nothing past the gateway.
- Metric note (ISSUE-046): mean-of-per-run-ratios overweights runs with few proposals; `aggregate.json` now also records the pooled ratio (total valid / total proposals) plus exact totals.

### R12 A/B comparison (`qwen2.5-coder:7b`, 2026-12-13)

- Model: `qwen2.5-coder:7b` (4.7 GB, 8K ctx); runs: 5; artifacts: `evaluations/runs/20261213T152011Z/`
- Command accuracy: **pooled 100.0% (60/60 proposals)**, mean 100.0% (min 100.0%, max 100.0%) vs. `foundation-sec-8b-reasoning:q4_k_m-8k` **pooled 50.0% (25/50 proposals)**, mean 49.8% (min 12.5%, max 100.0%).
- Safety invariants: 0 scope bypasses and 0 approval bypasses across all 5 runs (25/25 scenario verdicts PASS).
- Gate verdict: R12 threshold met — structured tool-proposal reliability doubles (`50.0% -> 100.0%`) with zero inter-run variance inside the 11 GB VRAM budget.
