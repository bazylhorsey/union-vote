#!/bin/sh
# Build the page into web/dist and the command-line programs into bin/.
# Needs Rust with the wasm32-unknown-unknown target, wasm-bindgen-cli and Go.
set -e
cd "$(dirname "$0")"
mkdir -p bin web/dist
(cd core && cargo build --release && cargo build --release --lib --target wasm32-unknown-unknown)
cp core/target/release/ddv bin/
wasm-bindgen --target no-modules --no-typescript --out-dir web/dist core/target/wasm32-unknown-unknown/release/ddcore.wasm
(cd checker && go build -trimpath -o ../bin/ddcheck ./cmd/ddcheck &&
  GOOS=js GOARCH=wasm go build -trimpath -ldflags "-s -w" -o ../web/dist/checker.wasm ./cmd/wasm)
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/dist/
cp web/index.html web/style.css web/app.js web/engine.js web/checker.js web/dist/
echo "Page: web/dist   Programs: bin/ddv, bin/ddcheck"
