# WICKET

A private, offline-first, locally hosted AI Red Team Operator for the
**authorized** red-team assessment lifecycle. Modular agents plan engagements,
coordinate registered security tools through a mandatory human-approval
gateway, interpret results, and produce professional reports - all inference
runs locally (Ollama), nothing leaves the machine.

**Core invariant: the AI proposes, the keeper disposes.** A wicket is the
small attended gate inside a larger gate: nothing passes until the human
keeper opens it. No command executes without explicit approval bound to its
exact arguments; all security checks (scope, policy, risk) run outside the LLM.

- Architecture and risk analysis: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Phase 1 build + acceptance guide: [docs/PHASE1.md](docs/PHASE1.md)
- Phase 2 human-approval gateway: [docs/PHASE2.md](docs/PHASE2.md)
- Phase 4 sandboxed tool adapters: [docs/PHASE4.md](docs/PHASE4.md)
- Phase 5 SQLite storage & specialist agents: [docs/PHASE5.md](docs/PHASE5.md)
- Phase 6 closed-loop results feedback & session persistence: [docs/PHASE6.md](docs/PHASE6.md)
- 60-second end-to-end walkthrough: [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md)
- Running bug/issue log (append-only): [docs/ISSUES.md](docs/ISSUES.md)

## Technology stack

| Layer | Language | Why |
|---|---|---|
| Agent platform, orchestration, LLM interface | Python 3.12+ | fastest iteration for prompts/planning; Ollama REST via httpx |
| Scope engine, approval-binding hashes, audit chain | **Rust** (PyO3 bridge) | security-critical hot path: memory-safe, deterministic, refuse-by-default, fuzzable |
| Tool-output normalizers (nmap XML etc.), Go-native toolchain integration | **Go** | the projectdiscovery tools are Go; static binaries drop into WSL2 with zero runtime deps |
| Inference | Ollama + `Foundation-Sec-8B-Reasoning` (official vendor GGUF) | 8B security-specialized reasoning model, fully local |
| Storage | SQLite (stdlib) | single-file engagement state, WAL mode |

Rust lives in `rust/wicket-scope` (pure core + optional Python bindings built
with maturin). Go lives in `go/wicket-normalize`. Neither ever talks to the
network; they are called by the Python security layer, never the reverse.

## Status

Phase 1 through 9 (Tier 1 chaining) complete - implemented and tested (`196/196` Python tests, `11/11` Rust tests, Go normalizer tests passing).

| Working now | Coming in later phases |
|---|---|
| Environment doctor, vendor-GGUF import, async Ollama client, reasoning/structured output, benchmark | Local RAG knowledge base (`knowledge/`: ChromaDB + local embeddings) |
| `wicket-scope` Rust core: scope matching, task-hash approval binding, audit chain (11 Rust tests + PyO3 bridge) | Local PDF export & LoRA fine-tuning (if needed) |
| `nmapnorm` Go normalizer: nmap XML -> unified JSON records (tested, binary verified) | |
| Human-approval gateway (`security/`): scope, deterministic risk, YAML policy, single-use task-hash binding, tamper-evident audit chain | |
| Sandboxed tool adapters (`integrations/`): `nmap` + Go `nmapnorm`, `subfinder`, `dnsx`, `httpx`, `nuclei`, `uro` with Door 2 verification | |
| SQLite WAL persistence (`storage/`) & specialist agent orchestrator (`agents/`, `prompts/`) | |
| Closed loop (`agents/results.py`, `run --continue`): executed-ticket results injected into the agent transcript — bounded, untrusted-framed, delivered once; persisted sessions | |
| Recon-to-webscan chaining (`run --from-recon`): deterministic ScopeChecker-partitioned discovery ingestion (subfinder/dnsx/nmap/httpx) + httpx + nuclei draft proposals + report-only out-of-scope section |
| Evaluation harness (`evaluations/`, `evaluate [--live]`): offline scripted regression suite + live Ollama benchmarking with zero-bypass invariants | |
| Deterministic reporting (`reporting/`, `report`): audit-verified Markdown engagement reports with `raw_sha256` provenance and Markdown escaping | |
| Operator CLI (`app/cli.py`): `doctor`, `model`, `ask`, `structured`, `benchmark`, `run`, `propose`, `tickets`, `approve`, `reject`, `execute`, `audit-verify`, `evaluate`, `report` | |

## Layout

```
app/                 CLI entry points
core/                config, Ollama client, model interface
security/            human-approval gateway, policy, risk, tamper-evident audit chain
integrations/        sandboxed tool adapters (Door 2 verification, Go nmapnorm bridge)
scripts/             doctor, benchmark, model import, build.sh (Rust + Go bootstrap)
rust/wicket-scope/   security core (scope, hashes, audit chain) + PyO3 bindings
go/wicket-normalize/ tool-output normalizers (nmapnorm)
config/              config.yaml, scope.yaml, policy.yaml (no secrets, ever)
tests/               Python unit + acceptance tests (196 passing)
docs/                ARCHITECTURE.md, PHASE1.md, PHASE2.md, PHASE4.md, WALKTHROUGH.md, ISSUES.md
agents/ knowledge/ storage/   (phases 3, 5-6)
```

## Quickstart

```bash
./scripts/build.sh               # build & install Rust wicket_scope wheel + Go nmapnorm binary
./scripts/import_model.sh        # official Foundation-Sec-8B-Reasoning Q4_K_M GGUF
python3 scripts/doctor.py        # verify GPU, WSL2, Ollama, model, tools
python3 -m app.cli model         # verified model metadata
python3 -m app.cli benchmark     # TTFT / throughput / VRAM vs thresholds
python3 -m pytest tests/ -v      # full test suite (requires scripts/build.sh first)
```

See [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) for the 60-second end-to-end
`propose -> approve -> execute -> audit-verify` walkthrough.

Target environment: Windows 11 + Kali Rolling (WSL2), RTX 3060 12 GB.
See [docs/PHASE1.md](docs/PHASE1.md) for full install commands.

## Non-negotiables

1. Human approval for every execution; approval binds exact arguments
   (enforced by the Rust `task_hash`).
2. Registered adapters only - the model never emits shell commands.
3. Scope and policy validation happen outside the LLM (Rust scope engine,
   refuse-by-default).
4. Tool output and model output are untrusted data.
5. Fully offline operation after setup; no cloud APIs, no hidden execution.
6. No fake success responses - features exist only with working code + tests.
7. Every bug we hit gets written to docs/ISSUES.md - no silent fixes.
