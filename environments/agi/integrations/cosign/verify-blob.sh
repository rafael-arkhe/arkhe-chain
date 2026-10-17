#!/usr/bin/env bash
set -euo pipefail
: "${1:?artifact path}"
: "${2:?signature path}"
: "${3:?certificate/public key selector}"
cosign verify-blob --signature "$2" --certificate "$3" "$1"
