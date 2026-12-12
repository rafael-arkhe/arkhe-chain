#!/usr/bin/env bash
set -e

# verify_t0.sh
# This script computes the deterministic SHA-256 hashes of all relevant files
# (ignoring T0.json, T0.json.bundle, verify_t0.sh and .git) and checks them against T0.json.

cd "$(dirname "$0")"

# Ensure jq is installed
if ! command -v jq &> /dev/null; then
    echo "jq is required but not installed. Please install jq."
    exit 1
fi

if [ ! -f "T0.json" ]; then
    echo "T0.json not found."
    exit 1
fi

echo "Verifying Arkhe T0 package..."

FAIL=0

# Iterate over all files in the directory except T0.json, T0.json.bundle, verify_t0.sh
FILES=$(find . -type f -not -name "T0.json" -not -name "T0.json.bundle" -not -name "verify_t0.sh" -not -path "*/.git/*" | sed 's|^\./||' | sort)

for file in $FILES; do
    # Calculate SHA256 hex lowercase
    actual_hash=$(sha256sum "$file" | awk '{print $1}')

    # Extract expected hash from T0.json
    expected_hash=$(jq -r ".artifacts[] | select(.path == \"$file\") | .sha256" T0.json)

    if [ -z "$expected_hash" ] || [ "$expected_hash" == "null" ]; then
        echo "FAIL: $file is not listed in T0.json"
        FAIL=1
    elif [ "$actual_hash" != "$expected_hash" ]; then
        echo "FAIL: Hash mismatch for $file"
        echo "  Expected: $expected_hash"
        echo "  Actual:   $actual_hash"
        FAIL=1
    else
        echo "OK: $file"
    fi
done

# Check if there are files in T0.json that don't exist
EXPECTED_FILES=$(jq -r ".artifacts[].path" T0.json)
for file in $EXPECTED_FILES; do
    if [ ! -f "$file" ]; then
        echo "FAIL: $file is listed in T0.json but does not exist"
        FAIL=1
    fi
done

if [ $FAIL -eq 0 ]; then
    echo "All hashes match successfully."
    exit 0
else
    echo "Verification failed."
    exit 1
fi
