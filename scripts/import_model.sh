#!/usr/bin/env bash
# Import the OFFICIAL Foundation-Sec-8B-Reasoning GGUF into local Ollama.
#
# Why this script exists:
#   As of 2026-12 there is NO official Ollama library entry for
#   Foundation-Sec-8B-Reasoning. Only third-party uploads exist on
#   ollama.com. Pulling those is a supply-chain risk (weights could differ
#   from Cisco's release). The official Q4_K_M GGUF is published by the
#   vendor itself on Hugging Face:
#     https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF
#   We download THAT, verify its size, and import it with a Modelfile.
#
# Usage:  ./scripts/import_model.sh [--q8] [config/config.yaml]
#   --q8  import the ~8.5GB Q8_0 variant instead of Q4_K_M (~4.9GB)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

QUANT="Q4_K_M"
SHA_FILE="Foundation-Sec-8B-Reasoning-Q4_K_M.gguf"
[[ "${1:-}" == "--q8" ]] && { QUANT="Q8_0"; SHA_FILE="Foundation-Sec-8B-Reasoning-Q8_0.gguf"; shift; }
CONFIG="${1:-config/config.yaml}"

MODEL_TAG="foundation-sec-8b-reasoning:q4_k_m-8k"
[[ "$QUANT" == "Q8_0" ]] && MODEL_TAG="foundation-sec-8b-reasoning:q8_0-8k"

HF_REPO="fdtn-ai/Foundation-Sec-8B-Reasoning-${QUANT}-GGUF"
MODELS_DIR="$REPO_ROOT/models"
mkdir -p "$MODELS_DIR"

echo "==> Checking Ollama"
command -v ollama >/dev/null || { echo "FATAL: ollama not on PATH"; exit 1; }

if ollama list | grep -q "^${MODEL_TAG}\b"; then
    echo "==> ${MODEL_TAG} already imported. Nothing to do."
    exit 0
fi

GGUF="$MODELS_DIR/$SHA_FILE"
if [[ ! -f "$GGUF" ]]; then
    echo "==> Downloading official ${QUANT} GGUF from HF: $HF_REPO"
    # huggingface-cli respects HF_HUB offline mode and resumes partial downloads.
    if ! command -v huggingface-cli >/dev/null; then
        echo "    Installing huggingface_hub CLI (pip install 'huggingface_hub[cli]')"
        python3 -m pip install --quiet "huggingface_hub[cli]"
    fi
    huggingface-cli download "$HF_REPO" "$SHA_FILE" \
        --local-dir "$MODELS_DIR" --local-dir-use-symlinks False
else
    echo "==> Reusing cached $GGUF"
fi

SIZE_MB=$(du -m "$GGUF" | cut -f1)
[[ "$QUANT" == "Q4_K_M" && "$SIZE_MB" -lt 4500 ]] && { echo "FATAL: GGUF suspiciously small ($SIZE_MB MB) - corrupted download"; exit 1; }
[[ "$QUANT" == "Q8_0"  && "$SIZE_MB" -lt 8000 ]] && { echo "FATAL: GGUF suspiciously small ($SIZE_MB MB) - corrupted download"; exit 1; }
echo "==> GGUF size check OK ($SIZE_MB MB)"

# Read num_ctx from config so the Ollama model matches the app config.
NUM_CTX=$(python3 -c "import sys,yaml;print(yaml.safe_load(open('$CONFIG'))['ollama']['num_ctx'])")
TEMP=$(python3 -c "import sys,yaml;print(yaml.safe_load(open('$CONFIG'))['ollama']['temperature'])")
TOP_P=$(python3 -c "import sys,yaml;print(yaml.safe_load(open('$CONFIG'))['ollama']['top_p'])")

cat > "$MODELS_DIR/Modelfile.${QUANT}" <<EOF
# Imported by scripts/import_model.sh - official vendor GGUF, not a third-party upload.
FROM ./$SHA_FILE
PARAMETER num_ctx ${NUM_CTX}
PARAMETER temperature ${TEMP}
PARAMETER top_p ${TOP_P}
EOF

echo "==> Importing into Ollama as ${MODEL_TAG}"
ollama create "$MODEL_TAG" -f "$MODELS_DIR/Modelfile.${QUANT}"

echo "==> Verifying import"
ollama list | grep "^${MODEL_TAG}" || { echo "FATAL: import failed"; exit 1; }

# NOTE: Ollama reads the tokenizer's chat_template from the GGUF; the upstream
# model uses a Llama-3.1 chat format with reasoning traces. No explicit
# TEMPLATE override is set on purpose - an incorrect hand-written template
# would corrupt reasoning behaviour. If `ollama show` reports no template,
# consult docs/PHASE1.md before overriding anything.

echo "==> Done. Verify reasoning behaviour with:"
echo "    python -m app.cli model"
echo "    python -m app.cli ask 'Summarize MITRE ATT&CK technique T1059 in one paragraph.'"
