#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
SOLID_BIN="${SOLID_BIN:-$(command -v solid)}"

echo "==> 1. Building @fortscan/fort-wallet-rpc & running tests..."
cd "$ROOT_DIR"
npm run build:rpc
npm run test

echo "==> 2. Building Routescan-style React + Tailwind SPA..."
npm run build:web

echo "==> 3. Building index-worker & verifier..."
npm run build:worker
npm run build:verifier

echo "==> 4. Compiling Rust wasm32-wasip2 Solid Hosted server..."
cd "$ROOT_DIR/solid-app"
cargo build --target wasm32-wasip2 --release

echo "==> 5. Wrapping supervisor.solid & bundling portable fortscan.solid..."
"$SOLID_BIN" build target/wasm32-wasip2/release/fortscan_server.wasm -o supervisor.solid --name fortscan
"$SOLID_BIN" pkg solid.toml --bundle -o fortscan.solid

echo "==> 6. Building Solid Hosted health sidecar..."
SOLID_BIN="$SOLID_BIN" "$ROOT_DIR/solid-app/health-sidecar/build.sh"

ls -lh "$ROOT_DIR/solid-app/fortscan.solid" "$ROOT_DIR/solid-app/health-sidecar/health-sidecar.solid"
echo "✓ Built $ROOT_DIR/solid-app/fortscan.solid"
