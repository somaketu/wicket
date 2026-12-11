#!/usr/bin/env bash
# Deterministic bootstrap build for WICKET's compiled components:
#   1. Rust PyO3 extension (`rust/wicket-scope` -> `.venv`)
#   2. Go output normalizer (`go/wicket-normalize/nmapnorm`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

for cmd in cargo go; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "error: required toolchain '$cmd' not found on PATH" >&2
        exit 1
    fi
done

if ! command -v maturin >/dev/null 2>&1; then
    echo "error: 'maturin' not found (activate .venv first)" >&2
    exit 1
fi

echo "[1/2] Building and installing Rust wicket-scope wheel..."
(
    cd "$REPO_ROOT/rust/wicket-scope"
    PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1 maturin build --release --features python
    pip install --force-reinstall --no-deps target/wheels/wicket_scope-*.whl
)

echo "[2/2] Building Go nmapnorm binary..."
(
    cd "$REPO_ROOT/go/wicket-normalize"
    go build -o nmapnorm ./cmd/nmapnorm
)

echo "Build complete: wicket_scope installed and go/wicket-normalize/nmapnorm ready."
