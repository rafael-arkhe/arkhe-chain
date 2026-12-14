#!/usr/bin/env bash
# Portão automatizado de pré-registro para Juno `x/clock` v2 (ADR-020).
#
# Bloqueia `junod tx clock register-contract` até que:
# 1. Os testes unitários confirmem `SudoMsg::Unjail {}` e `QueryMsg::GetCapabilities {}`.
# 2. O artefato WASM (`wasm32-unknown-unknown`) compile sem erros.
# 3. O benchmark na CosmWasm VM confirme consumo < 100.000 gas (meta <= 40.000 gas)
#    e execução bem-sucedida de `SudoMsg::Unjail {}` no bytecode final.
#
# Uso:
#   ./scripts/pre_register_check.sh --dry-run
#   ./scripts/pre_register_check.sh --contract <JUNO_CONTRACT_ADDR> --from <ADMIN_KEY> --chain-id <CHAIN_ID> --node <RPC_URL>

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"
CARGO_TARGET_DIR_EFFECTIVE="${CARGO_TARGET_DIR:-${WORKSPACE_ROOT}/target}"

DRY_RUN="false"
CONTRACT_ADDR=""
FROM_KEY=""
CHAIN_ID=""
NODE_URL=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --contract)
      CONTRACT_ADDR="${2:-}"
      shift 2
      ;;
    --from)
      FROM_KEY="${2:-}"
      shift 2
      ;;
    --chain-id)
      CHAIN_ID="${2:-}"
      shift 2
      ;;
    --node)
      NODE_URL="${2:-}"
      shift 2
      ;;
    *)
      echo "Argumento desconhecido: $1" >&2
      exit 2
      ;;
  esac
done

cd "${WORKSPACE_ROOT}"

echo "[1/3] Executando testes unitários (SudoMsg::Unjail e capacidades)..."
cargo test --locked -p xclock-heartbeat-supervisor --lib

echo "[2/3] Compilando artefato WASM otimizado (wasm32-unknown-unknown)..."
RUSTFLAGS="-Dwarnings -C link-arg=--allow-undefined -C target-cpu=mvp" \
  cargo build --locked --profile wasm-release --target wasm32-unknown-unknown -p xclock-heartbeat-supervisor --lib
WASM_OPT_BIN="${WASM_OPT:-wasm-opt}"
if command -v "${WASM_OPT_BIN}" >/dev/null 2>&1; then
  "${WASM_OPT_BIN}" -Os \
    --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
    --llvm-memory-copy-fill-lowering --signext-lowering \
    "${CARGO_TARGET_DIR_EFFECTIVE}/wasm32-unknown-unknown/wasm-release/xclock_heartbeat_supervisor.wasm" \
    -o "${CARGO_TARGET_DIR_EFFECTIVE}/wasm32-unknown-unknown/wasm-release/xclock_heartbeat_supervisor.opt.wasm" || true
fi

echo "[3/3] Executando benchmark CosmWasm VM (< 100k gas, meta <= 40k gas) e prova Sudo(unjail)..."
cargo test --locked -p xclock-heartbeat-supervisor --test gas_benchmark -- --nocapture

echo "Pré-registro verificado com sucesso: SudoMsg::Unjail {} e orçamento de gás aprovados."

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "Modo --dry-run ativo: junod tx clock register-contract não foi transmitido."
  exit 0
fi

if [[ -z "${CONTRACT_ADDR}" || -z "${FROM_KEY}" || -z "${CHAIN_ID}" || -z "${NODE_URL}" ]]; then
  echo "Erro: informe --contract, --from, --chain-id e --node (ou use --dry-run)." >&2
  exit 1
fi

if ! command -v junod >/dev/null 2>&1; then
  echo "Erro: binário 'junod' não encontrado no PATH." >&2
  exit 1
fi

echo "Registrando contrato ${CONTRACT_ADDR} no módulo Juno x/clock v2..."
junod tx clock register-contract "${CONTRACT_ADDR}" \
  --from "${FROM_KEY}" \
  --chain-id "${CHAIN_ID}" \
  --node "${NODE_URL}" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujuno -y
