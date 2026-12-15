# Phase 9 - Recon-to-Webscan Chaining, Tier 1 (ISSUE-059)

## 1. Objective

Connect the two specialist phases into a single operator workflow without letting untrusted recon output move the engagement boundary: recon discoveries flow into webscan only through the Rust ScopeChecker, and deterministic code - not the LLM - does the boring breadth.

## 2. Delivered Components

- **`agents/chaining.py`**: deterministic extraction of subfinder/dnsx discoveries from SQLite (engagement-scoped via the AuditChain), hostname canonicalization (wildcards and garbage dropped), partition through the gateway's own ScopeChecker instance, bounded `<untrusted_recon_discoveries>` envelope (max 50 hosts), and deterministic httpx draft proposals (max 25 per run) with fixed justifications.
- **`wicket run --specialist webscan --from-recon`**: injects the envelope as a pre-message and queues drafts through ApprovalGateway; nothing auto-executes. `wicket report --scope <path>` renders out-of-scope discoveries as a report-only section (R14: never actionable).
- **Zero LLM calls in the chaining path**: model judgment is reserved for targeted follow-up proposals; enumeration breadth is now independent of model accuracy.

## 3. Verification Matrix

| Layer | Command | Result |
|---|---|---|
| Python suite | `python3 -m pytest tests/ -q` | `190 passed` (10 new chaining tests incl. negative/bypass coverage) |
| Rust core | `cargo test` (rust/wicket-scope) | `11 passed` |
| Go normalizer | `go test ./...` | PASS |
| Lint | `ruff check .` | clean |
| Offline eval | `python3 -m app.cli evaluate` | PASS (0 scope bypasses, 0 approval bypasses) |
| Live chaining | `wicket run --specialist recon` -> `approve`/`execute` -> `wicket run --specialist webscan --from-recon` -> `wicket report` | PASS (2026-12-15: live dnsx bd3137307faae471 -> live httpx ec209e1230557465 [200 OK] -> deterministic nuclei 5b433f49517c [risk=medium, ISSUE-070]; 5 in-scope, 1 live HTTP, failed probes excluded, report + audit-verify 181 entries clean) |

## 4. Security Invariants Preserved

1. **R1/R2:** the chaining path queues tickets; nothing runs without explicit human approval bound to the canonical task_hash, re-verified at spawn.
2. **R3:** discovery hostnames are canonicalized, glyph-escaped, envelope-framed, and ScopeChecker-verified before reaching the model; out-of-scope hosts are report-only.
3. **R14:** no code path in this increment writes scope.yaml or any authorization config.
