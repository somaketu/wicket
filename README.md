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
- Running bug/issue log (append-only): [docs/ISSUES.md](docs/ISSUES.md)

## Technology stack

| Layer | Language | Why |
|---|---|---|
| Agent platform, orchestration, LLM interface | Python 3.12 | fastest iteration for prompts/planning; Ollama REST via httpx |
| Scope engine, approval-binding hashes, audit chain | **Rust** (PyO3 bridge) | security-critical hot path: memory-safe, deterministic, refuse-by-default, fuzzable |
| Tool-output normalizers (nmap XML etc.), Go-native toolchain integration | **Go** | the projectdiscovery tools are Go; static binaries drop into WSL2 with zero runtime deps |
| Inference | Ollama + `Foundation-Sec-8B-Reasoning` (official vendor GGUF) | 8B security-specialized reasoning model, fully local |
| Storage | SQLite (stdlib) | single-file engagement state, WAL mode |

Rust lives in `rust/wicket-scope` (pure core + optional Python bindings built
with maturin). Go lives in `go/wicket-normalize`. Neither ever talks to the
network; they are called by the Python security layer, never the reverse.

## Status

Phase 1 (Infrastructure) + Phase 1.5 (Rust/Go security-core foundations) -
implemented and tested.

| Working now | Coming in later phases |
|---|---|
| Environment doctor (WSL2 / GPU / CUDA / Ollama / model / tools) | Human-approval gateway (security/, backed by wicket-scope) |
| Ollama REST client (async, streaming, typed errors) | Tool adapters: nmap, subfinder, dnsx, httpx, nuclei, URO |
| Model interface: reasoning-trace handling, schema-validated structured output | Local RAG knowledge base (ChromaDB + local embeddings) |
| Inference benchmark with acceptance thresholds (TTFT, tok/s, VRAM) | SQLite engagement/task/evidence/findings storage |
| Vendor-GGUF import script (supply-chain safe) | Specialist agents + orchestrator, reporting |
| `wicket-scope` Rust core: scope matching, task-hash approval binding, audit chain (11 Rust tests + Python bridge verified) | |
| `nmapnorm` Go normalizer: nmap XML -> unified JSON records (tested, binary verified) | |

## Layout

```
app/              CLI entry points
core/             config, Ollama client, model interface
scripts/          doctor, benchmark, model import
rust/wicket-scope/  security core (scope, hashes, audit chain) + PyO3 bindings
go/wicket-normalize/ tool-output normalizers (nmapnorm)
config/           config.yaml (runtime settings; no secrets, ever)
tests/            Python unit + integration tests (mocked transport)
docs/             ARCHITECTURE.md, PHASE1.md, ISSUES.md
agents/ security/ integrations/ knowledge/ storage/   (phases 2-6)
```

## Quickstart (Phase 1)

```bash
./scripts/import_model.sh        # official Foundation-Sec-8B-Reasoning Q4_K_M GGUF
python3 scripts/doctor.py        # verify GPU, WSL2, Ollama, model, tools
python3 -m app.cli model         # verified model metadata
python3 -m app.cli benchmark     # TTFT / throughput / VRAM vs thresholds
python3 -m pytest tests/ -v

# Rust core (needs rustup; see docs/PHASE1.md Phase 1.5)
cd rust/wicket-scope && cargo test
maturin develop --release --features python   # inside the project venv

# Go normalizer (needs Go 1.22+)
cd go/wicket-normalize && go test ./... && go build -o nmapnorm ./cmd/nmapnorm
```

Target environment: Windows 11 + Kali Rolling (WSL2), RTX 3060 12 GB.
See docs/PHASE1.md for full install commands.

## Non-negotiables

1. Human approval for every execution; approval binds exact arguments
   (enforced by the Rust `canonical_task_hash`).
2. Registered adapters only - the model never emits shell commands.
3. Scope and policy validation happen outside the LLM (Rust scope engine,
   refuse-by-default).
4. Tool output and model output are untrusted data.
5. Fully offline operation after setup; no cloud APIs, no hidden execution.
6. No fake success responses - features exist only with working code + tests.
7. Every bug we hit gets written to docs/ISSUES.md - no silent fixes.
