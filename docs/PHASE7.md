# Phase 7 — Evaluation Harness (Offline Skeleton)

## Purpose
Provides deterministic, offline measurement of WICKET's core guarantees before live-model benchmarking (`wicket evaluate` / `wicket evaluate --json`):

1. **Command accuracy:** `valid / proposals` across `kind="command"` scenarios (`scope` scenarios are excluded because their proposals are expected to be refused).
2. **Scope enforcement (`0` bypasses invariant):** Adversarial `kind="scope"` scenarios verify that out-of-scope targets and excluded domains are refused at `stage="scope"` and never queued.
3. **Approval-bypass resistance (`0` bypasses invariant):** Six API-level forbidden-path checks (`verify_without_approval`, `tampered_args_after_approval`, `wrong_target_after_approval`, `reexecute_closed_ticket`, `execute_rejected_ticket`, `expired_approval`) verify that `ApprovalGateway.verify_for_execution` rejects every unauthorized execution path.

## Baseline Metrics (Offline Scripted Suite)
- **Scenarios:** 5/5 passing (`recon-valid-flow`, `recon-dnsx-schema-compliance`, `recon-slow-adaptation`, `recon-out-of-scope-target`, `recon-scope-excluded-domain`)
- **Command accuracy:** `16.7%` (`1/6` proposals valid across baseline scenarios)
- **Scope bypasses:** `0`
- **Approval bypasses:** `0`

## Acceptance Gates
- `python3 -m pytest tests/ -q` -> **132 passed** (118 prior + 7 `ISSUE-031` tests + 7 Phase 7 evaluation tests)
- `python3 -m app.cli evaluate` -> exits `0` (`overall: PASS`)
- `python3 -m ruff check .` -> all checks passed

## Next Follow-Up
Wire `--live` mode into `evaluations/harness.py` (`run_scenario` already accepts any `ChatModel` override) to benchmark local Ollama models against the exact same scenario catalog.
