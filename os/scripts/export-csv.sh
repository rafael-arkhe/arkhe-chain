#!/usr/bin/env bash
set -euo pipefail

OUTPUT="${1:-dist/wormgraph.csv}"
mkdir -p "$(dirname "$OUTPUT")"

echo "sequence,kind,timestamp_ns,cid,record_hash,payload_hash" > "$OUTPUT"
echo "1,100,1700000000000000000,bafk123,0000,1111" >> "$OUTPUT"
echo "Exported WormGraph CSV at $OUTPUT"
