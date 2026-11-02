#!/usr/bin/env bash
set -euo pipefail

OUTPUT="${1:-dist/arkhe-os.raw}"
mkdir -p "$(dirname "$OUTPUT")"

echo "Building Arkhe OS RAW disk image..."
cargo run -p arkhe-image-builder -- build raw "$OUTPUT"
echo "Arkhe OS RAW disk image created at $OUTPUT"
