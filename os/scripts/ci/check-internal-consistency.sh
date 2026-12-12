#!/usr/bin/env bash
set -euo pipefail

echo "Verificando consistência interna do repositório..."

# 1. Confirmar se todos os crates listados em Cargo.toml existem no disco
echo "1. Verificando crates declarados no Cargo.toml..."
for crate in $(grep -o 'crates/[^"]*' Cargo.toml); do
    if [ ! -d "$crate" ]; then
        echo "Erro: Crate '$crate' listado no Cargo.toml mas não existe no disco!"
        exit 1
    fi
done

# 2. Confirmar se todas as pastas em crates/ estão registradas no Cargo.toml
echo "2. Verificando se existem crates órfãos em crates/..."
for crate_dir in crates/*; do
    if [ -d "$crate_dir" ]; then
        if ! grep -q "\"$crate_dir\"" Cargo.toml; then
            echo "Erro: Crate '$crate_dir' existe no disco mas não está listado no Cargo.toml!"
            exit 1
        fi
    fi
done

echo "Consistência interna OK."
