#!/usr/bin/env bash
set -euo pipefail

EXPECTED_RUSTC="1.100.1"
EXPECTED_PNPM="11.25.0"

echo "==> [arkhe-chain] Validando toolchains do DevContainer unificado..."

for bin in rustc cargo uv node pnpm forge anvil; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "FAIL_CLOSED: binário obrigatório '${bin}' indisponível no PATH." >&2
    exit 1
  fi
done

RUSTC_VERSION="$(rustc --version)"
if [[ "${RUSTC_VERSION}" != *"${EXPECTED_RUSTC}"* ]]; then
  echo "FAIL_CLOSED: versão esperada de rustc é ${EXPECTED_RUSTC}, encontrado: ${RUSTC_VERSION}" >&2
  exit 1
fi

PNPM_VERSION="$(pnpm --version)"
if [[ "${PNPM_VERSION}" != "${EXPECTED_PNPM}" ]]; then
  echo "FAIL_CLOSED: versão esperada de pnpm é ${EXPECTED_PNPM}, encontrado: ${PNPM_VERSION}" >&2
  exit 1
fi

echo "  - ${RUSTC_VERSION}"
echo "  - $(cargo --version)"
echo "  - $(uv --version)"
echo "  - node $(node --version) / pnpm ${PNPM_VERSION}"
echo "  - $(forge --version | head -n 1)"
echo "  - $(anvil --version | head -n 1)"

if [[ ! -f ".env" && -f ".env.example" ]]; then
  cp ".env.example" ".env"
  echo "==> Arquivo .env criado a partir de .env.example (configure segredos privados antes de subir o runtime)."
fi

if [[ "${ARKHE_DEVCONTAINER_SKIP_SYNC:-0}" != "1" ]]; then
  echo "==> Sincronizando workspace Python (uv sync --frozen)..."
  uv sync --frozen

  echo "==> Instalando dependências Node/pnpm (pnpm install --frozen-lockfile)..."
  pnpm install --frozen-lockfile
else
  echo "==> ARKHE_DEVCONTAINER_SKIP_SYNC=1: sincronização de pacotes ignorada."
fi

echo "==> Validando manifesto do workspace Cargo (cargo metadata --no-deps --locked)..."
cargo metadata --no-deps --locked --format-version 1 >/dev/null

echo "==> Bootstrap do DevContainer de arkhe-chain concluído com sucesso."
echo "    Próximos passos sugeridos: make verify-static | make fmt | make test | make node-build"
