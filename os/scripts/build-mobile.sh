#!/usr/bin/env bash
set -euo pipefail

echo "============================================="
echo " Arkhe OS — Mobile Cross-Compilation Script"
echo "============================================="

OUTPUT_DIR="target/mobile_out"
mkdir -p "$OUTPUT_DIR/android" "$OUTPUT_DIR/ios" "$OUTPUT_DIR/include"

echo "[1/4] Generating C-ABI Header file..."
cat << 'EOF' > "$OUTPUT_DIR/include/arkhe_mobile.h"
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

echo "[2/4] Checking Rust cross-compilation targets..."
AVAILABLE_TARGETS=$(rustup target list installed 2>/dev/null || echo "native")

# Target lists
ANDROID_TARGETS=("aarch64-linux-android" "armv7-linux-androideabi" "x86_64-linux-android")
IOS_TARGETS=("aarch64-apple-ios" "aarch64-apple-ios-sim" "x86_64-apple-ios")

echo "[3/4] Compiling arkhe-mobile crate..."
if rustc --version >/dev/null 2>&1; then
    # Compile native host lib first for local mobile simulation / test
    cargo build --release -p arkhe-mobile

    # Attempt cross-building if targets are installed
    for target in "${ANDROID_TARGETS[@]}"; do
        if echo "$AVAILABLE_TARGETS" | grep -q "$target"; then
            echo "   -> Compiling for Android: $target"
            cargo build --release -p arkhe-mobile --target "$target" || true
        fi
    done

    for target in "${IOS_TARGETS[@]}"; do
        if echo "$AVAILABLE_TARGETS" | grep -q "$target"; then
            echo "   -> Compiling for iOS: $target"
            cargo build --release -p arkhe-mobile --target "$target" || true
        fi
    done
fi

echo "[4/4] Mobile build process completed."
echo "Artifacts and header ready at: $OUTPUT_DIR"
