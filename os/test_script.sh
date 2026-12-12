#!/bin/bash
set -e
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
