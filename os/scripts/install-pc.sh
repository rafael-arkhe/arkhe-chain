#!/usr/bin/env bash
set -euo pipefail

echo "=========================================="
echo " Arkhe OS — PC System Installer"
echo "=========================================="

PREFIX="${PREFIX:-/usr/local}"
BIN_DIR="$PREFIX/bin"
CONFIG_DIR="${ETC_DIR:-/etc/arkhe}"

echo "[1/4] Building release binaries..."
cargo build --release -p arkhe-os-core -p arkhe-ai-mcp

echo "[2/4] Installing binaries to $BIN_DIR..."
if [ -w "$BIN_DIR" ]; then
    cp target/release/arkhe-os "$BIN_DIR/arkhe-os"
    cp target/release/arkhe-mcp "$BIN_DIR/arkhe-mcp"
    chmod +x "$BIN_DIR/arkhe-os" "$BIN_DIR/arkhe-mcp"
else
    echo "Installing via sudo..."
    sudo cp target/release/arkhe-os "$BIN_DIR/arkhe-os"
    sudo cp target/release/arkhe-mcp "$BIN_DIR/arkhe-mcp"
    sudo chmod +x "$BIN_DIR/arkhe-os" "$BIN_DIR/arkhe-mcp"
fi

echo "[3/4] Creating configuration directory at $CONFIG_DIR..."
if [ -w "$(dirname "$CONFIG_DIR")" ]; then
    mkdir -p "$CONFIG_DIR"
    cat << 'EOF' > "$CONFIG_DIR/config.toml"
# Arkhe OS Reference Config
trust_anchor = "arkhe:reference-node-2026"
port_os = 8080
port_mcp = 8081
memory_budget_mb = 512
pqc_enabled = true
EOF
else
    sudo mkdir -p "$CONFIG_DIR"
    sudo bash -c "cat << 'EOF' > $CONFIG_DIR/config.toml
# Arkhe OS Reference Config
trust_anchor = \"arkhe:reference-node-2026\"
port_os = 8080
port_mcp = 8081
memory_budget_mb = 512
pqc_enabled = true
EOF"
fi

echo "[4/4] Installation complete!"
echo "Run 'arkhe-os' or 'arkhe-mcp' to launch."
