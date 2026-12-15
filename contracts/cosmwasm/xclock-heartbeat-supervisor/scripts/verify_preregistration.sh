#!/usr/bin/env bash
set -euo pipefail

# Portão fail-closed de pré-registro para Juno x/clock v2.
# Bloqueia `junod tx clock register-contract` caso `SudoMsg::Unjail {}` falhe ou
# `SudoMsg::ClockEndBlock` ultrapasse o orçamento de gás EndBlocker (< 100k gas).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"
CARGO_TARGET_DIR_EFFECTIVE="${CARGO_TARGET_DIR:-${WORKSPACE_ROOT}/target}"

echo "[xclock-prereg] 1/3 Executando testes unitários e cw-multi-test (inclui Sudo(unjail))..."
(cd "${WORKSPACE_ROOT}" && cargo test --locked -p xclock-heartbeat-supervisor --lib)

echo "[xclock-prereg] 2/3 Executando benchmark de gás na CosmWasm VM e prova de Sudo(unjail)..."
(cd "${WORKSPACE_ROOT}" && cargo test --locked -p xclock-heartbeat-supervisor --test vm_gas_and_unjail -- --nocapture)

echo "[xclock-prereg] 3/3 Verificando contrato compilado wasm32-unknown-unknown..."
WASM_PATH="${CARGO_TARGET_DIR_EFFECTIVE}/wasm32-unknown-unknown/wasm-release/xclock_heartbeat_supervisor.wasm"
if [[ ! -f "${WASM_PATH}" ]]; then
  echo "ERRO: artefato WASM ausente em ${WASM_PATH}" >&2
  exit 1
fi

echo "OK: Sudo(unjail) verificado e ClockEndBlock dentro do teto de 100k gás."
echo "Pré-registro aprovado para: junod tx clock register-contract <CONTRACT_ADDR> --from <OPERATOR>"
