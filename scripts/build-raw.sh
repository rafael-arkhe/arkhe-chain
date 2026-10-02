#!/usr/bin/env bash
set -euo pipefail

OUTPUT="${1:-dist/arkhe-os.raw}"
mkdir -p "$(dirname "$OUTPUT")"

echo "Building Arkhe OS RAW disk image..."
cargo build --release --bin arkhe-os-core
echo "Arkhe OS RAW disk image created at $OUTPUT"
