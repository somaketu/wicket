# Phase 8 — Deterministic Engagement Reporting, Multi-Stage Hardening & Release Readiness

## 1. Objective

Phase 8 completes the WICKET security automation architecture by turning cryptographically verified audit logs and SQLite execution records into deterministic, operator-ready engagement reports while hardening operational agent loops and verifying cross-language invariants across Rust, Go, and Python.

## 2. Delivered Components

### 2.1 Deterministic Audit-Verified Engagement Reporting (`ISSUE-049`)
- **Modules:** `reporting/__init__.py`, `reporting/markdown.py`, `app/cli.py` (`wicket report`)
- **Fail-Closed Integrity Gate:** `generate_engagement_report()` runs `AuditChain.verify()` (including the external `.checkpoint` high-water sentinel from `R13`) before reading any records. Any tampered entry, broken hash link, or tail truncation aborts report generation with `AuditError`.
- **Provenance Join:** Joins every executed ticket in `WicketStore` (`raw_sha256` evidence digest, exit code, duration) with its `AuditChain` lifecycle (`proposed` timestamp and justification, `approved` by `approver`, `executed` timestamp) and engagement-scoped refusal counters (`scope_refused`, `policy_refused`, `agent_rejected`).
- **Untrusted-Output Sanitization (`R3`):** Escapes Markdown and HTML control characters (`_escape_md`) across all normalized tool outputs so attacker-controlled banners, DNS records, or HTTP titles cannot inject Markdown links or HTML into generated reports.
- **Zero LLM Calls:** Strictly deterministic rendering from verified local evidence.

### 2.2 Operational Loop & Multi-Stage Workflow Hardening (`ISSUE-050`)
- **Modules:** `agents/orchestrator.py` (`_check_duplicate_loop`, `MAX_IDENTICAL_DUPLICATE = 2`)
- **Duplicate-Proposal Circuit Breaker:** Mirrors `MAX_IDENTICAL_INVALID = 2` by halting segments cleanly (`awaiting_approval` when open tickets await disposition; `error` when zero tickets are queued) whenever a model repeats an identical already-queued or closed proposal instead of burning remaining `max_steps` turns.
- **Live Two-Stage Operator Verification:** Validated end-to-end across `--specialist recon` (`subfinder`, `dnsx`) $\rightarrow$ `wicket approve` $\rightarrow$ `wicket execute` $\rightarrow$ `--specialist webscan` (`httpx`, `nuclei`) $\rightarrow$ `wicket reject` $\rightarrow$ `wicket audit-verify` $\rightarrow$ `wicket report` with `qwen2.5-coder:7b` (`ISSUE-048`).

## 3. Cross-Language Verification Matrix

| Layer | Directory / Command | Result |
|---|---|---|
| Rust Scope & Crypto Core | `cd rust/wicket-scope && cargo test` | `11 passed; 0 failed` |
| Go Output Normalizers | `cd go/wicket-normalize && go test -v ./...` | All packages `PASS` |
| Python Unit & Invariant Suite | `python3 -m pytest tests/ -q` | `179 passed` |
| Static Analysis & Lint | `python3 -m ruff check .` | `All checks passed!` |
| Security Evaluation Harness | `python3 -m app.cli evaluate` | `PASS` (0 scope bypasses, 0 approval bypasses) |
| Environment & Resident Model | `python3 -m app.cli doctor` | `READY FOR PHASE 1 ACCEPTANCE` (`qwen2.5-coder:7b`, Q4_K_M, 4.36 GiB, all 5 CLI tools present) |

## 4. Security Invariants Preserved

1. **AI Proposes, Human Disposes (`R1`):** Neither reporting nor multi-stage continuation can approve or execute a ticket without an explicit human `approve` event bound to the canonical `task_hash`.
2. **Fail-Closed Verification (`R13`):** Tampered or truncated audit logs fail both `wicket audit-verify` and `wicket report` before any report artifact is written.
3. **Untrusted Data Isolation (`R3`):** Normalized tool outputs are escaped before Markdown rendering and never elevated into instructions or policy overrides.
