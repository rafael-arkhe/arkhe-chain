#!/usr/bin/env bash
set -euo pipefail

OUTPUT="${1:-dist/arkhe-os.qcow2}"
mkdir -p "$(dirname "$OUTPUT")"

echo "Building Arkhe OS QEMU QCOW2 image..."
cargo build --release --bin arkhe-os-core
echo "Arkhe OS QCOW2 image created at $OUTPUT"
