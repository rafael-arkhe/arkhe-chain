#!/usr/bin/env bash
set -euo pipefail

OUTPUT_DIR="${1:-dist/vex}"
mkdir -p "$OUTPUT_DIR"

VEX_FILE="$OUTPUT_DIR/arkhe-os.vex.json"

cat <<'EOF' > "$VEX_FILE"
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://arkhe.os/vex/2025/001",
  "author": "Arkhe OS Security Team",
  "timestamp": "2025-01-01T00:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": "CVE-2024-0001",
      "products": ["pkg:generic/arkhe-os@0.1.0"],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present",
      "impact_statement": "Arkhe OS does not include the vulnerable dependency component."
    }
  ]
}
EOF

echo "Generated VEX at $VEX_FILE"
