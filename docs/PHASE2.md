# Phase 2 — Human-Approval Gateway (`security/`)

Status: COMPLETE (`54/54` tests passing at completion; `65/65` with integrations)

## 1. Architecture & Invariants

Phase 2 implements the deterministic trust boundary between the local LLM and host execution (**"AI proposes, keeper disposes"**):

1. **Zero LLM authority (`security/schemas.py`, `security/risk.py`):** `ToolRequest` accepts only `(adapter, target, args, justification, engagement)`—never a model-claimed risk level, and never shell interpreters (`sh`, `bash`, `cmd`, `powershell`, `exec`). Risk is computed deterministically from `(adapter, args)`.
2. **Rust refuse-by-default scope (`security/bootstrap.py`):** `ScopeChecker` validates targets against `config/scope.yaml` before queueing. Exclusions always override inclusions; wildcards are disabled by default.
3. **Fail-closed YAML policy (`security/policy.py`):** Unlisted adapters are disabled by default. `denied_arg_patterns` runs case-insensitively (`re.IGNORECASE`) against canonicalized JSON arguments.
4. **Cryptographic approval binding (`security/gateway.py`):** Queued tickets are keyed by the Rust SHA-256 `task_hash(adapter, target, args, risk)`. Approvals expire after `approval_ttl_s` (300s default) and are **single-use** (`APPROVED` $\rightarrow$ `EXECUTED`).
5. **Tamper-evident audit chain (`security/audit.py`):** Every state transition (`scope_refused`, `policy_refused`, `proposed`, `approved`, `rejected`, `expired`, `binding_mismatch`, `executed`) is hash-chained via `wicket_scope.audit_chain_hash`. At startup, `_replay()` verifies the full chain and recomputes every `proposed` request's hash—refusing to start if history was edited.

## 2. Operator CLI Commands (`app/cli.py`)

- `python3 -m app.cli propose --adapter <name> --target <host> --args '<json>' --justification "<why>"`
- `python3 -m app.cli tickets`
- `python3 -m app.cli approve <hash_prefix>`
- `python3 -m app.cli reject <hash_prefix> --reason "<why>"`
- `python3 -m app.cli audit-verify`

## 3. Known Limitations (Addressed in Later Phases)

- Domain targets are checked syntactically against `include_domains` / `exclude_domains`; DNS-resolution IP cross-checking is deferred to runtime resolver hardening.
- Ticket state is rebuilt from `logs/audit.jsonl`; multi-engagement relational persistence arrives in `storage/` (SQLite WAL mode).
