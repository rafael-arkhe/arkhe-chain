#!/usr/bin/env bash
set -euo pipefail

echo "Verificando consistência interna do repositório..."
# Confirmar se todos os crates listados em Cargo.toml existem no disco
for crate in $(grep -o 'crates/[^"]*' Cargo.toml); do
    if [ ! -d "$crate" ]; then
        echo "Erro: Crate $crate listado no Cargo.toml mas nao existe no disco!"
        exit 1
    fi
done
echo "Consistência interna OK."
