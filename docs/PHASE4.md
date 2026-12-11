# PHASE 4 — Sandboxed Tool Adapters (Door 2)

Phase 2 decides WHO may run (the human, via the approval gateway). Phase 4
decides HOW anything runs: every subprocess in WICKET is spawned by
`integrations/base.py`, under cryptographic approval binding, closed argument
schemas, hard resource bounds, and structured output normalization. There is
no other code path to a process.

## What exists now

| Component | File | Job |
|---|---|---|
| **Sandboxed base** | `integrations/base.py` | `BaseAdapter` ABC (execute pipeline below), `run_bounded_subprocess` (shell=False, timeout, byte caps), `resolve_binary` (venv-collision-proof). |
| Data contracts | `integrations/schemas.py` | `NormalizedRecord` (adapter, target, record_type, data) and `ExecutionResult` (hash, argv, exit code, duration, raw sha256, truncated flag, records, excerpts). |
| Nmap adapter | `integrations/nmap.py` | nmap XML stdout -> Go `nmapnorm` -> host_ports records. |
| Recon adapters | `integrations/recon.py` | subfinder, dnsx, httpx, nuclei (JSONL), uro (plain URLs). |
| Registry | `integrations/registry.py` | the ONLY place adapter names resolve to code: `get_adapter(name)` raises on unknown names. |
| Acceptance tests | `tests/test_integrations.py` | 12 tests incl. TOCTOU drift, single-use seal, shell-injection pass-through, timeout kill, output cap, and closed schema rejection. |

## The execution pipeline (six steps, always in this order)

`BaseAdapter.execute(gateway, task_hash, target, args, risk)`:

1. **Door 2 verification.** `gateway.verify_for_execution(...)` recomputes
   the canonical hash from the ACTUAL parameters. Unapproved, expired,
   already-executed, or drifted proposals raise BEFORE any process is
   spawned. This is the cryptographic gate - steps 2-6 are unreachable
   without it.
2. **Strict argument validation.** `args_schema.model_validate(args)` against
   a CLOSED Pydantic model (`ConfigDict(extra="forbid")` - extra keys fail,
   types fail, ranges fail). A proposal that passed policy regexes can still
   die here.
3. **Deterministic argv compilation.** `build_command(target, validated)` -
   pure code, model input can only land inside validated fields. No shell,
   ever: `asyncio.create_subprocess_exec` (`shell=False`). Shell metacharacters
   in validated string fields are passed through LITERALLY as argv elements
   (enforced by `test_shell_metacharacters_are_passed_literally_without_shell`).
4. **Bounded execution.** Hard timeout per adapter (60-300s), 512 KiB per
   stream (configurable), runaway processes are killed on timeout
   (`test_timeout_kills_runaway_subprocess`), truncation is recorded in
   `ExecutionResult.truncated`.
5. **Normalization.** Raw stdout -> typed `NormalizedRecord`s. nmap XML is
   piped through the Go `nmapnorm` normalizer (Phase 1.5); the JSONL tools
   are parsed line-by-line with non-JSON lines preserved as `{"raw": line}`
   (nothing is silently dropped).
6. **Seal.** `gateway.mark_executed(task_hash)` transitions `APPROVED` ->
   `EXECUTED` and chains an `executed` audit event. The ticket is single-use:
   a second `execute()` on the same hash raises before spawning anything
   (`test_approved_ticket_executes_once_and_seals`).

## Binary resolution (ISSUE-019)

When a virtualenv is active, `.venv/bin/httpx` (Python httpx CLI) shadows
ProjectDiscovery's `~/go/bin/httpx`. `resolve_binary(name)` resolves in this
order: explicit path -> `~/go/bin/<name>` (for Go tools) -> `$PATH` with
`$VIRTUAL_ENV/bin` filtered out -> plain `$PATH`. Missing binaries raise
`AdapterBinaryNotFound` - never a silent fallback to the wrong tool.

## The nmap bridge

`nmap -Pn -n -sT|-sS -T1..T3 -oX - [target]` -> stdout XML -> stdin of
`go/wicket-normalize/nmapnorm` -> JSON host records -> `host_ports`
NormalizedRecords. Build the normalizer first:

    cd go/wicket-normalize && go build -o nmapnorm ./cmd/nmapnorm

`test_nmap_adapter_pipes_xml_through_go_nmapnorm` FAILS LOUDLY
(`AdapterBinaryNotFound`) if the binary is missing - this is intentional, not
a flaky test.

## Closed per-adapter argument schemas

The model can only fill these fields (`extra="forbid"`); everything else is rejected:

| Adapter | Schema | Hard limits |
|---|---|---|
| nmap | `ports` (`^[0-9,\-]+$`), `top_ports` (1-1000), `scan_type` (connect/syn), `timing_template` (T1/T2/T3) | T4/T5 and `--script` are UNGRAMMATICAL at this layer |
| subfinder | `all_sources`, `threads` (1-50) | passive only |
| dnsx | `type` (A/AAAA/CNAME/MX/TXT/NS), `threads` (1-100) | stdin-fed, no shell |
| httpx | `ports` (`^[0-9,]+$`), `tech_detect`, `follow_redirects` | probe only |
| nuclei | `templates`, `severity` (enum), `rate_limit` (1-150) | exploit/local-template modes unreachable |
| uro | `urls`, `whitelist`, `blacklist` | never touches the target |

## Acceptance gates (all green)

| # | Gate | Test |
|---|---|---|
| 1 | Registry exposes exactly the six adapters | `test_registry_exposes_all_core_adapters` |
| 2 | Go binary preferred over venv shadow | `test_resolve_binary_prefers_go_bin_over_venv` |
| 3 | Unapproved ticket NEVER spawns a process | `test_unapproved_ticket_never_spawns_subprocess` |
| 4 | TOCTOU: drifted args raise ApprovalBindingError | `test_toctou_arg_drift_blocks_execution_and_never_runs` |
| 5 | Approved ticket executes and seals; second run blocked | `test_approved_ticket_executes_once_and_seals` |
| 6 | Shell metacharacters pass literally without shell | `test_shell_metacharacters_are_passed_literally_without_shell` |
| 7 | Runaway subprocess killed on timeout | `test_timeout_kills_runaway_subprocess` |
| 8 | Output cap enforced and reported | `test_output_cap_truncates_large_stdout` |
| 9 | argv compilers exact and shell injection rejected | `test_nmap_and_recon_command_compilers` |
| 10 | nmap XML -> nmapnorm -> host_ports end to end | `test_nmap_adapter_pipes_xml_through_go_nmapnorm` |
| 11 | Invalid args raise clean AdapterValidationError | `test_adapter_validation_error_raises_cleanly` |
| 12 | Closed schemas reject unknown extra keys | `test_closed_schemas_reject_unknown_extra_keys` |

Full suite: `python3 -m pytest tests/ -q` -> **66 passed**.

## Known limitations (carried forward deliberately)

1. Resource bounds use timeout + output bytes (no cgroups/namespaces).
2. Normalization preserves unknown JSONL lines as `{"raw": line}`.
3. CLI `cmd_execute` reads `gw._tickets` (internal API, closes when orchestrator lands).
4. Single-approver model and on-disk audit log remain open (`PHASE2.md` limitations 2-3).
5. `naabu` stays disabled (`enabled: false`) in `config/policy.yaml` until `NaabuAdapter` is registered.
6. Nuclei allows up to 300s at 150 r/s; human approval gates aggressive template runs.

## Issues logged during this phase

ISSUE-019 (`.venv/bin/httpx` shadows `~/go/bin/httpx` on PATH -> `resolve_binary(prefer_go_bin=True)`). See `docs/ISSUES.md`.
