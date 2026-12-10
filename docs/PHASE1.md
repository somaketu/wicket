# Phase 1: Infrastructure - Build & Acceptance Guide

Phase 1 delivers: verified environment, configured Ollama runtime with the
official Foundation-Sec-8B-Reasoning GGUF, a typed model interface with
structured-output support, environment doctor, inference benchmark, and the
CLI. Everything after model download runs fully offline.

## 1. Installation (Windows 11 + Kali Rolling in WSL2)

### 1.1 Windows side (one-time)

```powershell
# GPU: keep the Game Ready Driver current - it ships the WSL CUDA components.
# No Linux driver inside WSL. Verify passthrough after installing Kali:
wsl -d kali-linux
```

### 1.2 Kali inside WSL2

```bash
# --- System prep -----------------------------------------------------------
sudo apt update && sudo apt -y upgrade
sudo apt -y install python3 python3-venv python3-pip git curl

# --- GPU passthrough check (inside WSL) ------------------------------------
/usr/lib/wsl/lib/nvidia-smi   # must print driver + RTX 3060. If missing,
                              # update the Windows driver, then: wsl --shutdown

# --- Ollama -----------------------------------------------------------------
curl -fsSL https://ollama.com/install.sh | sh
ollama --version

# --- Project + venv ---------------------------------------------------------
cd ~
git clone <your-repo-url> WICKET   # or copy the folder
cd WICKET
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# --- Kali security tooling (used from Phase 4 onward; install now to pass doctor cleanly)
sudo apt -y install nmap
# projectdiscovery tools (subfinder, dnsx, httpx, nuclei):
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest
```

### 1.3 Import the official model (do NOT `ollama pull` third-party uploads)

```bash
./scripts/import_model.sh                 # official Q4_K_M (~4.9 GB)
# or, if Phase 7 later justifies higher precision:
./scripts/import_model.sh --q8            # official Q8_0 (~8.5 GB)
```

The script downloads the vendor GGUF from
`huggingface.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF`, size-checks
it, generates a Modelfile with `num_ctx`/`temperature` from `config/config.yaml`,
and registers it locally as `foundation-sec-8b-reasoning:q4_k_m-8k`.

## 2. Running the Phase 1 tooling

```bash
# Environment verification (exit 0 = ready; details per check)
python3 scripts/doctor.py

# If Ollama runs on Windows (not WSL): point the app at the Windows host
python3 scripts/doctor.py --suggest-host
export REDTEAM_OLLAMA_HOST=http://<windows-host-ip>:11434

# Model metadata (quantization, context, file size)
python3 -m app.cli model

# First contact + reasoning-trace inspection (acceptance gate 5)
python3 -m app.cli ask "Summarize MITRE ATT&CK technique T1059 in one paragraph." --reasoning

# Structured-output round trip (acceptance gate 6) - must print valid JSON
python3 -m app.cli structured

# Benchmark with thresholds (acceptance gates 7-8); writes logs/benchmark_report.json
python3 -m app.cli benchmark

# Unit tests
python3 -m pytest tests/ -v
```

## 3. Acceptance tests (all must pass before Phase 2)

| # | Gate | Command | Expected |
|---|---|---|---|
| 1 | Platform | `python3 scripts/doctor.py` | `platform` check PASS (Linux under WSL2) |
| 2 | GPU | doctor | `nvidia-gpu` PASS, shows RTX 3060, 12288 MiB |
| 3 | CUDA in WSL2 | doctor | `cuda-wsl2` PASS (`libcuda.so` present) |
| 4 | Ollama + model | doctor | `ollama-server` PASS; `primary-model` PASS with `quant=Q4_K_M` |
| 5 | Reasoning traces | `cli ask ... --reasoning` | Either `message.reasoning` or `<think>` trace rendered separately from the answer; answer text is clean |
| 6 | Structured output | `cli structured` | Valid `TaskProposal` JSON printed; invalid first attempt is repaired by retry (watch the log) |
| 7 | Throughput | `cli benchmark` | median >= 15 tok/s output generation |
| 8 | Latency | `cli benchmark` | median TTFT <= 3 s (after warm-up) |
| 9 | VRAM | `cli benchmark` | peak <= 11,000 MB |
| 10 | Tests | `pytest tests/ -v` | all green (26 as of Phase 1) |
| 11 | Offline | disable networking, re-run 4-8 | identical results (nothing but 127.0.0.1/host traffic) |

Exit code convention: `doctor` returns 1 when any hard check fails (warnings
do not fail), 2 on internal error; `benchmark` returns 1 on missed thresholds,
2 on setup error.

## 3.5 Phase 1.5: Rust + Go security-core foundations

### Install toolchains (Kali in WSL2)

```bash
# Rust (user-local, no sudo)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
source "$HOME/.cargo/env"

# Go (user-local)
GO_VER=1.22.5
curl -fsSL "https://go.dev/dl/go${GO_VER}.linux-amd64.tar.gz" -o /tmp/go.tgz
mkdir -p "$HOME/.local" && tar -C "$HOME/.local" -xzf /tmp/go.tgz
export PATH="$HOME/.local/go/bin:$PATH"    # add to ~/.bashrc

# maturin builds the Rust->Python wheel (into the project venv)
pip install maturin
```

### Build + verify Rust core

```bash
cd rust/wicket-scope
cargo test                                    # 11 tests: scope refuse-by-default,
                                              # key-order-independent task hash,
                                              # tamper-detecting audit chain
maturin develop --release --features python   # installs 'wicket_scope' into venv
python3 -c "
import wicket_scope as w
eng = w.ScopeChecker(['192.168.56.0/24'], ['lab01.example.local'], [], [])
print(eng.check_host('192.168.56.14'))        # allowed=True
print(eng.check_host('evil.example.com'))     # allowed=False
print(w.task_hash('dnsx', 'lab01.example.local', {'type': 'A'}, 'low'))
"
```

### Build + verify Go normalizer

```bash
cd go/wicket-normalize
go vet ./... && go test ./...                 # fixture-based parser tests
go build -o nmapnorm ./cmd/nmapnorm
nmap -oX - -p 80 scanme.nmap.example  | ./nmapnorm   # once lab tools exist;
                                                     # otherwise: ./nmapnorm -file some-scan.xml
```

### Acceptance (Phase 1.5)

| # | Gate | Expected |
|---|---|---|
| 1 | `cargo test` | 11 passed, 0 failed |
| 2 | maturin wheel + bridge demo | `check_host` returns refused for out-of-scope hosts; `task_hash` stable across key order |
| 3 | `go test ./...` | all green |
| 4 | `nmapnorm` smoke test | valid JSONL for sample XML; exit 2 + stderr on malformed input |

### Issue-log workflow (docs/ISSUES.md)

Every bug, build failure, or environment quirk gets an append-only entry in
docs/ISSUES.md: symptom, root cause, fix, prevention, status. When you hit
something on your machine (WSL2 GPU, maturin, driver, model import), log it
there with the template at the top of the file - that file is the project's
memory. Eleven entries are already seeded from today's build.

## 4. Known limitations (Phase 1, honest list)

1. **No agent behavior yet.** Phase 1 is infrastructure only: there is no
   planning, no task proposal flow beyond the `structured` demo, no tool
   execution, no persistence. That is deliberate (spec: one working module at
   a time).
2. **`sec-tools-present` check is name-based.** A Python package binary named
   `httpx` can false-positive until Phase 4 adds version fingerprinting per
   tool.
3. **Benchmark numbers are empty until run on the RTX 3060.** Thresholds in
   `config/config.yaml` are engineering estimates (Q4_K_M 8B on a 3060
   typically lands 25-40 tok/s); the first real run is the gate, and
   thresholds may be re-baselined once, with justification, before Phase 2.
4. **Reasoning-trace format is assumed to be one of two shapes** (`<think>`
   inline or `message.reasoning`). Gate 5 verifies this on real hardware; if
   the trace appears in a third format, `split_reasoning` gets a fourth
   pattern before Phase 2 agent prompts are written.
5. **No context-window management.** The interface truncates nothing yet;
   Phase 2 adds budgets with the context manager.
6. **Windows-host Ollama topologies** are supported via config/env but only
   lightly tested; the recommended topology is Ollama inside WSL2.
7. **Model license**: `NOTICE.md` in the vendor repo must be reviewed before
   non-personal use; the import script does not do this for you.
