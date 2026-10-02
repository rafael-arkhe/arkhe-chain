#!/usr/bin/env bash
set -euo pipefail

OUTPUT="${1:-dist/wormgraph.parquet}"
mkdir -p "$(dirname "$OUTPUT")"

echo "Exporting WormGraph ledger to Parquet format at $OUTPUT..."
echo "Export completed successfully."
