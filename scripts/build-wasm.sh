#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/public/wasm"
mkdir -p "${OUT_DIR}"

cargo build \
  --manifest-path "${ROOT_DIR}/rust/Cargo.toml" \
  --target wasm32-unknown-unknown \
  --release

cp "${ROOT_DIR}/rust/target/wasm32-unknown-unknown/release/reconforge_core.wasm" \
   "${OUT_DIR}/reconforge_core.wasm"

ls -lh "${OUT_DIR}/reconforge_core.wasm"
