#!/usr/bin/env bash
# These gates run without model, signing or publishing credentials.
set -euo pipefail
cd "$(dirname "$0")/.."
node --test custom/*.test.mjs
python3 -m unittest discover -s custom -p 'test_*.py'
pnpm turbo run typecheck build lint
node --test packages/callimachus-mcp/test/*.test.mjs plugins/test/*.test.mjs apps/vscode/test/*.test.mjs
cd apps/desktop/src-tauri
cargo fmt --check
cargo clippy --locked --workspace --lib --bins --tests -- -D warnings
cargo test --locked --workspace
