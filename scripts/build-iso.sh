#!/usr/bin/env bash
set -euo pipefail

OUTPUT="${1:-dist/arkhe-os.iso}"
mkdir -p "$(dirname "$OUTPUT")"

echo "Building Arkhe OS Bootable ISO image..."
cargo run -p arkhe-iso -- build "$OUTPUT"
echo "Arkhe OS ISO artifact created at $OUTPUT"
