# PHASE 2 — The Human-Approval Gateway

Phase 2 turns the Phase 1.5 Rust primitives into the living choke point of
WICKET: nothing reaches a tool without passing through
`security/gateway.py`, and every decision is committed to a tamper-evident
audit chain.

> Phase numbering note: `docs/ISSUES.md` entries ISSUE-012…015 were originally
> written under a different numbering and now appear as ISSUE-014, 016, 017,
> 018 in the repo lineage (ISSUE-012/013 were consumed by the model-import
> fixes). The entries below reference the CURRENT repo numbering.

## What exists now

| Component | File | Job |
|---|---|---|
| Data contracts | `security/schemas.py` | ToolRequest (model's proposal, untrusted), RiskAssessment, ApprovalTicket, GatewayVerdict. `shell`-type adapters rejected at schema level. |
| Policy engine | `security/policy.py` + `config/policy.yaml` | adapter whitelist (unknown = disabled), per-adapter risk ceilings, denied arg patterns, justification requirement. Data, not code. |
| Risk classifier | `security/risk.py` | deterministic rules from (adapter, args); the model's claimed risk is ignored - the schema does not even have a risk field. |
| Audit chain | `security/audit.py` | append-only JSONL; each entry hashes the previous one (Rust `audit_chain_hash`). Doubles as gateway state store. |
| **The gateway** | `security/gateway.py` | propose -> scope (Rust) -> risk -> policy -> queue -> approve/reject -> verify_for_execution. Fail closed everywhere. |
| Bootstrap | `security/bootstrap.py` | one call that wires scope + policy + audit + gateway from YAML. |
| CLI | `app/cli.py` | `propose`, `tickets`, `approve`, `reject`, `audit-verify` (Phase 4 adds `execute`). |

## The approval binding, end to end

1. Agent produces a ToolRequest. It CANNOT declare its own risk and CANNOT
   ask for a shell adapter.
2. `submit()`:
   - scope: Rust `ScopeChecker.check_host(target)` - refuse-by-default;
   - risk: `classify()` - deterministic bumps (NSE scripts, T4/T5 timing,
     brute/wordlist args, ...);
   - policy: `check_request()` - disabled adapter / risk ceiling / denied
     args / empty justification each refuse with named rules;
   - hash: Rust `task_hash(adapter, target, args, risk)` - canonical,
     key-order independent;
   - audit: `proposed` event appended and chained.
3. Human: `approve <hash-prefix>` or `reject <hash-prefix> --reason ...`.
   Approvals expire after `policy.approval_ttl_s` (default 300s).
4. `verify_for_execution(hash, adapter, target, args, risk)` - adapters MUST
   call this right before running (see `docs/PHASE4.md`, "Door 2"). It
   recomputes the hash from the ACTUAL parameters: any drift voids the
   approval (`ApprovalBindingError`), an expired/unapproved ticket refuses
   (`ApprovalError`). Only a ticket in `APPROVED` state passes; once
   `mark_executed()` seals it, it can never run again.
5. Tickets survive restarts: the gateway rebuilds its state by replaying the
   audit log. If the log is tampered with, the gateway REFUSES TO START.

## Acceptance gates (all green)

| # | Gate | Command |
|---|---|---|
| 1 | Full suite incl. 26 security tests | `python3 -m pytest tests/ -q` (50+ passed at Phase 2; 66 after Phase 4) |
| 2 | Lint clean | `python3 -m ruff check .` |
| 3 | In-scope proposal queues with low risk | CLI `propose` -> QUEUED |
| 4 | Out-of-scope target refused at scope stage | CLI `propose --target 8.8.8.8` -> REFUSED (stage scope) |
| 5 | NSE script args refused by policy | CLI `propose --adapter nmap --args '{"script": "vuln"}'` -> REFUSED (denied_arg) |
| 6 | Unregistered adapter disabled | `sqlmap` -> REFUSED (adapter_disabled) |
| 7 | Approval binds exact params | tests: modified args/target -> ApprovalBindingError |
| 8 | Approval expiry | tests: FakeClock + TTL -> ApprovalError expired |
| 9 | Audit chain tamper detection | CLI `audit-verify` after editing log -> TAMPERED at seq N |
| 10 | Tampered log blocks gateway start | tests: ApprovalGateway(...) -> GatewayError tampered |
| 11 | Restart replay honors approvals | tests: two gateways, same log |

## Known limitations

1. ~~No adapters execute anything yet~~ RESOLVED by Phase 4 (`docs/PHASE4.md`):
   the gateway approves and binds; `integrations/` executes underneath it.
2. Single-approver model: anyone with shell access can approve. The audit
   chain records WHO (approver name) but does not authenticate them.
3. The audit log lives on the same disk as everything else. An attacker with
   root can rewrite it and recompute the chain. Tamper-EVIDENCE, not
   tamper-PROOF; a future phase can chain the log onto WORM storage or
   remote notarization.
4. ~~Policy arg-pattern matching is regex-over-JSON~~ MITIGATED by Phase 4:
   per-adapter closed Pydantic schemas (`extra="forbid"`) validate args
   structurally BEFORE the gateway executes them. The regex layer stays as
   defense in depth.
5. `gw._tickets` is accessed by the CLI for display and by `cmd_execute` -
   internal API, will get a public read-only view when the orchestrator
   lands.

## Issues logged during this phase (current repo numbering)

ISSUE-014 (`maturin` `python-source`), ISSUE-016 (`task_hash` shadowing),
ISSUE-017 (replay trusted logged hash -> fail-closed hardening),
ISSUE-018 (CLI `--config` recurrence). See `docs/ISSUES.md`.
