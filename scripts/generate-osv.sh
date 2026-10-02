#!/usr/bin/env bash
set -euo pipefail

OUTPUT_DIR="${1:-dist/osv}"
mkdir -p "$OUTPUT_DIR"

OSV_FILE="$OUTPUT_DIR/ARKHE-2025-001.json"

cat <<'EOF' > "$OSV_FILE"
{
  "schema_version": "1.6.0",
  "id": "ARKHE-2025-001",
  "published": "2025-01-01T00:00:00Z",
  "modified": "2025-01-01T00:00:00Z",
  "summary": "Sample Arkhe OS Advisory",
  "details": "No active vulnerabilities identified in base distribution.",
  "affected": [
    {
      "package": {
        "ecosystem": "ArkheOS",
        "name": "arkhe-os"
      },
      "ranges": [
        {
          "type": "SEMVER",
          "events": [
            { "introduced": "0.1.0" },
            { "fixed": "0.1.1" }
          ]
        }
      ]
    }
  ]
}
EOF

echo "Generated OSV at $OSV_FILE"
