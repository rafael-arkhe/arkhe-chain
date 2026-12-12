#!/usr/bin/env bash
set -euo pipefail

echo "=========================================="
echo " Arkhe OS — Mobile Installer (Termux / NDK)"
echo "=========================================="

PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
LIB_DIR="$PREFIX/lib"
INCLUDE_DIR="$PREFIX/include"

mkdir -p "$BIN_DIR" "$LIB_DIR" "$INCLUDE_DIR"

echo "[1/3] Building arkhe-mobile crate..."
cargo build --release -p arkhe-mobile -p arkhe-os-core -p arkhe-ai-mcp

echo "[2/3] Installing headers and binaries to $PREFIX..."
cp target/release/arkhe-os "$BIN_DIR/" 2>/dev/null || true
cp target/release/arkhe-mcp "$BIN_DIR/" 2>/dev/null || true

if [ -f "target/release/libarkhe_mobile.so" ]; then
    cp target/release/libarkhe_mobile.so "$LIB_DIR/"
fi

if [ -f "target/release/libarkhe_mobile.a" ]; then
    cp target/release/libarkhe_mobile.a "$LIB_DIR/"
fi

cat << 'EOF' > "$INCLUDE_DIR/arkhe_mobile.h"
#ifndef ARKHE_MOBILE_H
#define ARKHE_MOBILE_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

char* arkhe_mobile_init(const char* config_json);
int32_t arkhe_mobile_verify(const char* hash_ptr);
char* arkhe_mobile_execute_mcp(const char* prompt_json);
char* arkhe_mobile_status(void);
void arkhe_mobile_free_string(char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* ARKHE_MOBILE_H */
EOF

echo "[3/3] Arkhe Mobile installed successfully."
echo "Binary directory: $BIN_DIR"
echo "Library directory: $LIB_DIR"
echo "Include directory: $INCLUDE_DIR"
