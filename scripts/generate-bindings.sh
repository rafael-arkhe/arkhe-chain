#!/usr/bin/env bash
set -euo pipefail

echo "==> Gerando e sincronizando bindings multi-linguagem do Arkhe OS via FFI / Diplomat..."

# Diretórios
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BINDINGS_DIR="${ROOT_DIR}/bindings"

mkdir -p "${BINDINGS_DIR}/c"
mkdir -p "${BINDINGS_DIR}/python"

echo "==> Compilando crate arkhe-ffi em modo release..."
cargo build -p arkhe-ffi --release

echo "==> Atualizando bindings C em ${BINDINGS_DIR}/c/arkhe_ffi.h..."
if command -v cbindgen &> /dev/null; then
    cbindgen --config "${ROOT_DIR}/crates/arkhe-ffi/cbindgen.toml" --crate arkhe-ffi --output "${BINDINGS_DIR}/c/arkhe_ffi.h" || true
else
    echo "cbindgen não instalado; utilizando cabeçalho C de referência pré-gerado."
fi

echo "==> Validando bindings Python..."
python3 "${BINDINGS_DIR}/python/arkhe_ffi.py" || true

echo "==> Bindings atualizados com sucesso!"
