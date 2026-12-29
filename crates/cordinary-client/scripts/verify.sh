#!/bin/sh
# Canonical engineering verification for cordinary-client.
# Runs the complete gate: format, strict lints, the full test suite.
set -eu
cd "$(dirname "$0")/.."

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
# The real-key authority proofs need the pinned bundle; CI always supplies it.
if [ -n "${CORDINARY_AUTHORITY_BUNDLE:-}" ]; then
  cargo test --lib -- --ignored
fi
