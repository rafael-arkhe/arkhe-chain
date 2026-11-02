#!/usr/bin/env bash
set -euo pipefail

OUTPUT="${1:-dist/arkhe-os.ova}"
mkdir -p "$(dirname "$OUTPUT")"

echo "Building Arkhe OS Virtual Appliance OVA..."
cargo run -p arkhe-image-builder -- build ova "$OUTPUT"
echo "Arkhe OS OVA created at $OUTPUT"
