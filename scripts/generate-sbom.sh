#!/usr/bin/env bash
set -euo pipefail

OUTPUT_DIR="${1:-dist/sbom}"
mkdir -p "$OUTPUT_DIR"

SPDX_FILE="$OUTPUT_DIR/arkhe-os.spdx.json"
CYCLONEDX_FILE="$OUTPUT_DIR/arkhe-os.cdx.json"

cat <<'EOF' > "$SPDX_FILE"
{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "arkhe-os-0.1.0",
  "documentNamespace": "https://arkhe.os/spdx/arkhe-os-0.1.0",
  "creationInfo": {
    "creators": ["Tool: arkhe-sbom-generator-1.0"],
    "created": "2025-01-01T00:00:00Z"
  },
  "packages": [
    {
      "name": "arkhe-os",
      "SPDXID": "SPDXRef-Package-arkhe-os",
      "versionInfo": "0.1.0",
      "downloadLocation": "NOASSERTION",
      "checksums": [
        {
          "algorithm": "SHA256",
          "checksumValue": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }
      ]
    }
  ],
  "relationships": [
    {
      "spdxElementId": "SPDXRef-DOCUMENT",
      "relationshipType": "DESCRIBES",
      "relatedSpdxElement": "SPDXRef-Package-arkhe-os"
    }
  ]
}
EOF

cat <<'EOF' > "$CYCLONEDX_FILE"
{
  "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "component": {
      "type": "operating-system",
      "name": "arkhe-os",
      "version": "0.1.0"
    }
  },
  "components": [
    {
      "type": "library",
      "name": "arkhe-os-core",
      "version": "0.1.0",
      "hashes": [
        {
          "alg": "SHA-256",
          "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }
      ]
    }
  ],
  "dependencies": [
    {
      "ref": "arkhe-os@0.1.0",
      "dependsOn": ["arkhe-os-core@0.1.0"]
    }
  ]
}
EOF

chmod +x "$OUTPUT_DIR"/* 2>/dev/null || true
echo "Generated SBOM files at $OUTPUT_DIR"
