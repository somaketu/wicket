# Phase 3 / 4 — Sandboxed Tool Integrations (`integrations/`)

Status: COMPLETE (`65/65` tests passing)

## 1. Adapter Sandboxing Pipeline

Every adapter in `integrations/` subclasses `BaseAdapter` (`integrations/base.py`) and runs inside a 6-step sandbox:

1. **Door 2 Verification (`gateway.verify_for_execution`):** Recomputes the Rust `canonical_hash` from live `(adapter, target, args, risk)` immediately before spawning. Any parameter drift (`ApprovalBindingError`), expiry, prior execution, or unapproved state aborts before process creation.
2. **Typed Schema Validation:** Arguments are validated against closed Pydantic models (`NmapArgs`, `SubfinderArgs`, `DnsxArgs`, `HttpxArgs`, `NucleiArgs`, `UroArgs`) with no raw CLI flag passthrough.
3. **Shell-Free Compilation (`shell=False`):** `build_command()` compiles validated fields into an explicit `argv` list executed via `asyncio.create_subprocess_exec(*argv)`.
4. **Bounded Execution:** Subprocesses run under a hard wall-clock `timeout_s` and a 512 KiB per-stream output cap (`truncated=True` when exceeded).
5. **Structured Normalization:** Raw stdout is parsed into `NormalizedRecord` objects; `NmapAdapter` pipes `-oX -` XML directly into `go/wicket-normalize/nmapnorm`.
6. **Single-Use Sealing (`gateway.mark_executed`):** Transitions the ticket to `EXECUTED` in the audit chain so an approved ticket cannot run twice.

## 2. Build & Path Prerequisites

- **Go normalizer binary:** Build `go/wicket-normalize/nmapnorm` via `(cd go/wicket-normalize && go build -o nmapnorm ./cmd/nmapnorm)`.
- **Binary resolution (`ISSUE-019`):** `resolve_binary(..., prefer_go_bin=True)` checks `~/go/bin` before `$VIRTUAL_ENV/bin` so `.venv/bin/httpx` does not shadow ProjectDiscovery's `~/go/bin/httpx`.
