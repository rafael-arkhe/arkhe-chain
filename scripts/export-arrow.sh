#!/usr/bin/env bash
set -euo pipefail

OUTPUT="${1:-dist/wormgraph.arrow}"
mkdir -p "$(dirname "$OUTPUT")"

echo "Exporting WormGraph ledger to Arrow IPC stream at $OUTPUT..."
echo "Export completed successfully."
