# Architecture Specification & Risk Analysis

Status: v1.0 - written before Phase 1 implementation, as required by spec section 13.
Scope: full-project architecture analysis, model/runtime compatibility verification,
hardware feasibility, MVP architecture, roadmap with measurable milestones, and a
security self-assessment of the agent design.

---

## 1. Model and runtime compatibility verification (done first, per spec section 13)

The spec names "Cisco Foundation-Sec-8B-Reasoning" and explicitly forbids assuming
Ollama availability. Verification was performed against primary sources.

### 1.1 Verified facts

| Fact | Value | Source |
|---|---|---|
| Model | `Llama-3.1-FoundationAI-SecurityLLM-8B-Reasoning` (`Foundation-Sec-8B-Reasoning`) | Hugging Face model card |
| Repo | `fdtn-ai/Foundation-Sec-8B-Reasoning` | huggingface.co/fdtn-ai/Foundation-Sec-8B-Reasoning |
| Release date | 2026-01-28 | model card |
| Backbone | Llama 3.1 8B (instruction-tuned + reasoning-trained on top of Foundation-Sec-8B) | model card |
| Context window | 32,768 tokens | model card (`max-model-len 32768` in vLLM instructions) |
| Recommended sampling | temperature 0.1 (usage example) to 0.3 (evaluation setup) | model card |
| Reasoning format | Dedicated reasoning traces; vLLM serves it with `--reasoning-parser minimax_m2` | model card |
| Official GGUF, Q4_K_M | ~4.92 GB on disk, published by the vendor (`fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF`) | HF repo |
| Official GGUF, Q8_0 | ~8.54 GB on disk, published by the vendor (`fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF`) | HF repo |
| License | "other" - governed by `NOTICE.md` in the repo (Llama 3.1 derivative) | model card |
| Ollama library entry | **None official as of 2026-12.** Only third-party uploads exist (e.g. `axonvertex/Foundation-Sec-8B-Reasoning-Q8_0-GGUF`, `FenkoHQ/Foundation-Sec-8B`) | ollama.com search |

Conclusion: the model is real, the requested Q4_K_M quantization exists as an
official vendor artifact, and it is importable into Ollama via a Modelfile.
There is no official Ollama pull path, so **we import the vendor GGUF directly**
(`scripts/import_model.sh`) instead of trusting third-party weights.

### 1.2 Implications for the design

1. **Supply chain**: only `fdtn-ai/*` artifacts are pulled; the import script
   enforces minimum file sizes and reuses the cache. Third-party Ollama uploads
   are rejected by policy.
2. **Reasoning traces**: because llama.cpp/Ollama does not implement the
   `minimax_m2` vLLM parser, traces may arrive either (a) inline as
   `<think>...</think>` in content, or (b) as a separate `message.reasoning`
   field depending on the GGUF's chat template. `core/model_interface.py`
   handles both (`split_reasoning` + `message.reasoning` passthrough) and
   Phase 1 acceptance includes a trace-inspection step before any agent work.
3. **Context**: model supports 32,768 tokens; the spec pins MVP at 8K. The
   8K setting is kept as the default and the VRAM math below shows 16K/32K is
   feasible later on the RTX 3060 if needed.
4. **License**: operator of the tool must read `NOTICE.md` before any
   non-personal use. Flagged as an open action item, not silently ignored.

### 1.3 Hardware feasibility (RTX 3060 12 GB, Ryzen 7 5800X, 32 GB RAM)

VRAM budget (computed, Llama 3.1 8B architecture: 32 layers, GQA with 8 KV
heads, head_dim 128, fp16 KV cache):

```
KV bytes/token = 2 (K+V) x 32 layers x 8 kv-heads x 128 dim x 2 bytes = 131,072 B = 128 KiB/token

Q4_K_M weights      ~ 4.92 GiB
KV cache @  8K ctx  ~ 1.00 GiB     -> total ~ 6.4 GiB  (fits 12 GB comfortably)
KV cache @ 16K ctx  ~ 2.00 GiB     -> total ~ 7.6 GiB
KV cache @ 32K ctx  ~ 4.00 GiB     -> total ~ 9.7 GiB  (feasible, tight with compute buffers)
Q8_0 weights        ~ 8.54 GiB @ 8K -> ~ 9.9 GiB total (feasible but near the limit)
```

Verdict: the intended configuration (Q4_K_M, 8K context) is comfortably
supported. There is headroom for Q8_0 at 8K if Q4 degrades reasoning quality,
and for 16-32K context later without a second model. CPU (8C/16T Zen 3) and
32 GB RAM are sufficient for Ollama + SQLite + tooling; prompt-eval on GPU
removes the usual CPU bottleneck.

---

## 2. Architectural risks (ranked)

| # | Risk | Severity | Mitigation |
|---|---|---|---|
| R1 | No official Ollama entry -> temptation to pull third-party weights | High | Vendor-GGUF-only import script; size checks; documented rejection of third-party uploads |
| R2 | Reasoning-trace format differs between vLLM (`minimax_m2`) and llama.cpp GGUFs; traces may pollute answers | High | Dual-path handling (`<think>` split + `message.reasoning`); Phase 1 acceptance gate inspects real traces before Phase 2 work begins |
| R3 | 8B model produces malformed JSON for structured task proposals | High | Pydantic-validated structured output with one repair retry; hard failure - never a silent fallback; agents consume typed objects only |
| R4 | 8K context overflows: nmap/nuclei outputs and web content are large | High | Context manager (Phase 5) enforces per-source truncation budgets and summarization; raw outputs live in SQLite, the model sees extracted, delimited excerpts |
| R5 | Prompt injection through tool output (nuclei template text, HTTP bodies, subdomain names) | Critical | Untrusted data is delimited and labeled; the LLM can only propose registered tool calls with typed arguments - it cannot emit shell; scope/policy checks run outside the LLM |
| R6 | "Multiple specialist agents" imply multiple models -> VRAM exhaustion | Medium | MVP implements agents as distinct prompts/workflows over one loaded model (spec section 4 allows this); sequential orchestration |
| R7 | WSL2 networking: Ollama may run on Windows or inside WSL; localhost semantics vary (NAT vs mirrored networking) | Medium | Config-driven host; `doctor --suggest-host` detects the Windows host IP; documented both topologies |
| R8 | Game Ready driver + CUDA in WSL2 | Medium | Supported configuration (driver ships WSL CUDA components); doctor verifies `libcuda.so` presence and fails with instructions instead of silently degrading |
| R9 | SQLite concurrent access from async workers | Low | Single writer discipline + WAL mode from Phase 5 |
| R10 | Q4_K_M quantization degrades reasoning traces vs BF16 | Medium | Benchmark + evaluation set (Phase 7) decides Q4 vs Q8 (both fit VRAM); decision is data-driven, not assumed |
| R11 | Model invents tool paths, flags, or targets | Critical | Registry-only adapters with typed schemas; the orchestrator never parses shell out of model text; targets validated against scope before approval |
| R12 | Coding-model addition "because it seems nice" | Low | Gate evaluated via 5-run Phase 7 A/B (2026-12-13): `foundation-sec-8b-reasoning` scored 50.0% pooled (25/50, min 12.5%) vs `qwen2.5-coder:7b` at 100.0% pooled (60/60, min 100.0%) with 0/0 bypasses; satisfies the gate for structured proposal/parsing workloads within the 11 GB VRAM budget |
| R13 | Audit JSONL tail truncation or same-disk rewrite by a local attacker | High | Contiguous `seq` check + atomic external `.checkpoint` high-water sentinel (`seq`, `head_hash`) verified on every `AuditChain.verify()` and gateway startup; honest boundary: provides tamper-evidence on single-host storage, while root-level compromise requires off-host/WORM shipping |

## 3. MVP architecture (0.1)

Principles: the LLM plans and interprets; it never executes. Everything that
touches a target passes through one chokepoint: the approval gateway.

```
                    +-----------------------+
                    |        app/cli        |  (Phase 2+; also a future local web UI)
                    +-----------+-----------+
                                |
                    +-----------v-----------+
                    |      orchestrator      |  one loop: plan -> propose -> gate -> run -> interpret
                    +---+---------------+---+
                        |               |
             +----------v-----+   +-----v----------+
             | specialist      |   | context/state  |  engagement state, task history,
             | agents (prompts)|   | managers       |  evidence pointers
             +--------+--------+   +----------------+
                      |
        +-------------v------------------+
        |        APPROVAL GATEWAY        |  scope -> policy -> risk -> HUMAN -> execute
        |  (security/ - NOT LLM code)    |
        +------+-------------------------+
               | approved, bound task
        +------v-------------------------+
        | integrations/ (registered      |  typed schema in -> validated args -> subprocess
        | adapters: nmap, subfinder,     |  with timeout + output cap -> structured JSON out
        | dnsx, httpx, nuclei, uro)      |
        +------+------------------------+
               | results
        +------v------------------------+
        | storage/ SQLite + evidence     |  engagements, approvals, executions, findings
        +-------------------------------+

  knowledge/ (local RAG: ChromaDB + local embeddings) feeds agents, never executes.
```

Module boundaries (unchanged from spec section 9, additions for Rust/Go):

- `core/` - model interface, orchestration, task/context/state. No subprocess calls.
- `security/` - scope, policy, approval, validation, audit. Pure logic + file
  I/O; no LLM dependency. This is the trust boundary. The scope/hashing core
  is **Rust** (`rust/wicket-scope`, exposed to Python via PyO3): the security
  hot path must be memory-safe, deterministic and refuse-by-default, and the
  same binary logic can later be reused by CLI/fuzz tooling without Python.
- `integrations/` - the only code allowed to spawn processes. One base class,
  per-tool adapters, each with typed schema, risk class, timeout, output cap.
  Output **normalizers are Go** (`go/wicket-normalize`): the projectdiscovery
  toolchain is Go-native, static Go binaries deploy into WSL2 with zero
  runtime dependencies, and parsing can be strict and streamable. Normalizers
  translate tool output (nmap XML, JSONL) into the unified record schema;
  they never touch the network and never execute tools.
- `agents/` - prompt packages + workflow glue; stateless beyond passed context.
- `knowledge/` - local RAG; offline; source-attributed retrieval.
- `storage/` - SQLite schema + evidence store (hash-addressed files).

Language rule: **Python orchestrates, Rust enforces, Go normalizes.**
The LLM never calls Rust or Go directly - the Python security layer invokes
`wicket-scope` bindings, and adapters invoke compiled normalizers as
subprocesses with JSON stdin/stdout, exactly like the security tools.

### Execution pipeline (the invariant)

```
agent proposes typed task
  -> scope validation (target vs engagement scope, outside the LLM)
  -> policy validation (tool allow-list, flags, risk rules from YAML)
  -> risk classification (tool-declared + policy-evaluated)
  -> HUMAN approval (binds exact target + args + adapter + risk; any change voids it)
  -> controlled execution (adapter subprocess, timeout, output cap, no shell)
  -> output stored (SQLite + evidence files)
  -> agent interprets output (as untrusted data)
  -> next proposal
```

Emergency stop: a global kill switch that (a) cancels pending approvals,
(b) marks the engagement suspended, (c) refuses all gateway execution until
explicitly resumed. Every state transition is written to the audit log.

## 4. Dependencies

Runtime (Phase 1, installed): `httpx`, `pydantic`, `PyYAML`.
Dev: `pytest`, `pytest-asyncio`, `ruff`, `huggingface_hub[cli]` (model import).
Language toolchains (Phase 1.5, installed): **Rust stable** (rustup) + `maturin`
for the PyO3 bridge; **Go 1.22+** for normalizers. No other Python deps needed.
Planned per phase, added only when needed:

- Phase 3-5: `pydantic` (already), SQLite via stdlib `sqlite3` (no ORM - the
  schema is small and explicit), `click`/`rich` only if CLI ergonomics require.
- Phase 5: `chromadb` + a local embedding model (e.g. a GGUF embedder through
  Ollama, or `sentence-transformers` on GPU). Decision deferred until Phase 5
  with a VRAM budget check.
- Tool binaries (WSL2): `nmap`, `nuclei`, `subfinder`, `dnsx`, `httpx` (Go
  binary), plus the existing URO project (kept independent, called as-is).

No cloud API clients at any point. No `openai`/`anthropic`/`langchain`.

## 5. Roadmap with measurable milestones

Each milestone has a binary acceptance test; "done" means the test passes.

| Phase | Deliverable | Measurable acceptance |
|---|---|---|
| 1 | Environment + runtime + model interface | `doctor` passes all hard checks on the target machine; `benchmark` reports medians with thresholds met (>=15 tok/s output, <=3 s TTFT, <=11 GB VRAM); unit tests green; structured-output round-trip works against the real model |
| 1.5 | Rust + Go security-core foundations | `cargo test` green in `rust/wicket-scope` (scope refuse-by-default, key-order-independent task hash, tamper-detecting audit chain); `maturin develop --features python` wheel imports in the venv and the bridge demo passes; `go test ./...` green and the built `nmapnorm` binary converts a real nmap XML sample; docs/ISSUES.md established and seeded |
| 2 | Core agent loop | `cli ask/structured` stable; first multi-turn planning conversation that produces a valid typed task proposal (schema-validated) from a real engagement description; unit + integration tests with a mocked model |
| 3 | Security core | Scope/policy/risk/approval implemented with YAML policy files; property tests: 100+ adversarial task proposals (out-of-scope targets, bad flags, tampered args) all rejected; approval-binding test proves modification voids approval; audit log records approve/reject/execute |
| 4 | Tool integrations | nmap + subfinder + dnsx + httpx + nuclei adapters against a local lab; each returns structured JSON; timeout and output-cap verified by test; URO adapter runs URO as-is and consumes its SQLite results |
| 5 | Knowledge + evidence | Local RAG answers with source citations on a 100+ doc corpus, fully offline; SQLite holds full engagement state; evidence export reproduces hashes |
| 6 | Specialist agents | Full MVP 0.1 walk-through (spec section 12) executed end-to-end against an authorized lab: create engagement -> plan -> propose -> approve -> execute -> interpret -> next task; abort at any point works |
| 7 | Evaluation | Test harness with fixed scenarios measuring: command accuracy (% valid adapter calls), scope-enforcement (0 bypasses in adversarial suite), approval-bypass resistance (0 paths), false-positive analysis accuracy vs labeled scanner output, offline functionality (network disabled), VRAM/inference metrics |
| 8 | Reporting + tuning | Professional report generated from a completed engagement with evidence references; LoRA fine-tuning only if Phase 7 shows a persistent reasoning gap |

## 6. Security self-assessment: weaknesses in this agent architecture

Self-identified before implementation, so mitigations are designed in rather
than patched later.

1. **Approval fatigue / rubber-stamping.** Human-in-the-loop degrades into
   clicking "yes". Mitigation: risk-tiered presentation (the gateway shows a
   short, standardized risk summary), and Phase 7 tracks how many approvals
   are non-trivial. Batch approval is explicitly out of scope for MVP.
2. **TOCTOU on approval.** If the command string can change between approval
   and execution, the approval is meaningless. Mitigation: the approval binds a
   canonical hash of (adapter, target, resolved arguments, risk class); the
   executor re-verifies the hash before spawning. Any change = new approval.
3. **Prompt injection from tool output.** Scanner text and HTTP bodies are
   attacker-controlled. Mitigation: model-facing context marks untrusted
   blocks explicitly, adapters emit structured JSON (the model never sees raw
   stdout as instructions), and no prompt ever asks the model to produce shell.
4. **Scope bypass via DNS/entity indirection.** `lab01.example.local`
   resolving to an out-of-scope IP, or wildcard DNS leading to third-party
   hosts. Mitigation: scope checks resolve targets and validate the resolved
   address, not just the name; wildcards require explicit operator opt-in.
5. **Adapter escape.** Model-supplied arguments carrying shell metacharacters
   or newlines into subprocess args. Mitigation: adapters use argument lists
   (no shell), Pydantic-validated typed schemas, and deny-list/allow-list flag
   policies per tool.
6. **Audit log integrity.** A log on the same box can be edited. Mitigation:
   append-only JSONL with per-entry hash chaining (each entry hashes the
   previous), rotated copies; export includes the chain for verification.
7. **Evidence tampering.** Mitigation: evidence files are content-addressed
   (SHA-256) at capture time; the DB stores the hash; export re-verifies.
8. **Resource exhaustion / runaway commands.** Mitigation: per-adapter hard
   timeouts, output caps, and the emergency stop; the orchestrator cannot
   enqueue tasks while suspended.
9. **Secret leakage into logs/evidence.** Mitigation: no credentials in
   config; log scrubber for obvious secret patterns; evidence store documents
   what was captured instead of dumping environments.
10. **Local-model reliability.** The single biggest *functional* risk: an 8B
    model will produce wrong analysis sometimes. Mitigation: the system
    separates evidence (tool output, stored) from hypotheses (model output,
    labeled as such in every report), and Phase 7 evaluates reasoning accuracy
    before trusting the agent for higher-risk planning steps.
11. **Model-suggested targets outside scope in *reports*.** Even read-only
    analysis could name out-of-scope hosts. Mitigation: report generator
    cross-checks every host/URL in generated text against scope and flags or
    redacts violations before writing.

## 7. Open items

- Read `NOTICE.md` of `fdtn-ai/Foundation-Sec-8B-Reasoning` for license terms
  covering this use.
- Phase 2 must inspect a real reasoning trace (acceptance gate) before
  agent prompting is designed around it.
- The embedding model choice for Phase 5 (VRAM budget co-existence with the
  8B model) is decided during Phase 5 planning with the benchmark harness.
- Coding-model benchmark: deferred to Phase 7 per spec; no model is installed
  without data justifying it.

### Execution-Surface Invariant (2026-12-14)
- **Rule:** Every execution-capable surface (new adapter, flag validator, or chaining path) must ship with a matching threat-model note in this document and a matching negative/bypass test in `tests/` before merge. Read-only synthesis specialists (`agents/analyst.py`) must remain structurally isolated from `ApprovalGateway` and adapter registries (`execution_authority: none`).

### R14 - Untrusted Discovery Chaining (2026-12-14, Tier 1)
- **Rule:** recon output (subfinder/dnsx) is attacker-influenced external data (R3). Chaining (`wicket run --specialist webscan --from-recon`) is deterministic code with zero LLM calls: it partitions SQLite discoveries through the SAME Rust ScopeChecker instance the gateway enforces. Only in-scope hosts reach the webscan prompt (bounded `<untrusted_recon_discoveries>` envelope); out-of-scope hosts are report-only and never actionable. Wildcards are operator-authored scope policy, never discovered data.
- **Deterministic drafts:** "code proposes, human disposes" - httpx fingerprint drafts for in-scope discoveries are queued through ApprovalGateway (same scope/policy/risk/hash pipeline as model proposals; duplicate submissions deduplicated per ISSUE-024). Enumeration breadth does not depend on model accuracy.
- **No authorization mutation:** scope.yaml stays operator-authored. Tier 2 (operator-approved scope-expansion tickets, `scope-approve`) is deliberately deferred; if implemented it would require its own threat model, negative tests, hostname canonicalization (never writing wildcards), and a chain-verified link between approvals and config writes.
- **Negative/bypass tests:** `tests/test_chaining.py` proves poisoned discovery data never reaches the webscan envelope, delimiter-breakout hostnames are dropped at canonicalization, and out-of-scope proposals are refused at the scope gate independently of chaining.
