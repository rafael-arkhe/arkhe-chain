#!/usr/bin/env bash
# Script versionado de implantação e registro do contrato ReceiptAnchor no módulo x/feepay da Juno.
# Aplica explicitamente wallet_limit = 100 via `junod tx feepay update-wallet-limit`
# e exclui cw-hooks (neutralizado pela Proposta 380 da Juno).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"
CARGO_TARGET_DIR_EFFECTIVE="${CARGO_TARGET_DIR:-${WORKSPACE_ROOT}/target}"
CONFIG_MANIFEST="${SCRIPT_DIR}/feepay-config.json"

JUNO_CHAIN_ID="${JUNO_CHAIN_ID:-uni-7}"
JUNO_NODE="${JUNO_NODE:-https://rpc.uni.junonetwork.io:443}"
GAS_PRICES="${GAS_PRICES:-0.025ujunox}"
SPONSOR_FUND_AMOUNT="${SPONSOR_FUND_AMOUNT:-10000000ujunox}"
WALLET_LIMIT="${WALLET_LIMIT:-100}"
WASM_PATH="${WASM_PATH:-${CARGO_TARGET_DIR_EFFECTIVE}/wasm32-unknown-unknown/wasm-release/receipt_anchor.wasm}"
ADMIN_KEY="${ADMIN_KEY:-arkhe-admin}"
ADMIN_ADDR="${ADMIN_ADDR:-}"
ALLOWED_RELAYERS_JSON="${ALLOWED_RELAYERS_JSON:-}"
EMITTER_ADDRESSES_JSON="${EMITTER_ADDRESSES_JSON:-}"
AXELAR_IBC_RECEIVER="${AXELAR_IBC_RECEIVER:-}"
AXELAR_SOURCE_CHAINS_JSON="${AXELAR_SOURCE_CHAINS_JSON:-[\"arbitrum\"]}"
AXELAR_SOURCE_ADDRESSES_JSON="${AXELAR_SOURCE_ADDRESSES_JSON:-}"
AXELAR_CHAIN_ID="${AXELAR_CHAIN_ID:-axelar-testnet-lisbon-3}"
CONTRACT_LABEL="${CONTRACT_LABEL:-arkhe-receipt-anchor-v1}"
DRY_RUN="${DRY_RUN:-false}"

if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN="true"
fi

if [[ ! -f "${CONFIG_MANIFEST}" ]]; then
  echo "ERRO: manifesto de configuração não encontrado em ${CONFIG_MANIFEST}" >&2
  exit 1
fi

if ! [[ "${WALLET_LIMIT}" =~ ^[0-9]+$ ]] || (( WALLET_LIMIT < 1 || WALLET_LIMIT > 1000000 )); then
  echo "ERRO: WALLET_LIMIT deve estar no intervalo [1, 1000000]; obtido '${WALLET_LIMIT}'" >&2
  exit 1
fi

run_cmd() {
  if [[ "${DRY_RUN}" == "true" ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

if [[ "${DRY_RUN}" == "true" ]]; then
  ADMIN_ADDR="${ADMIN_ADDR:-juno1admin0000000000000000000000000000000000}"
  ALLOWED_RELAYERS_JSON="${ALLOWED_RELAYERS_JSON:-[\"juno1relayer00000000000000000000000000000000\",\"juno1axelaribc000000000000000000000000000000\"]}"
  EMITTER_ADDRESSES_JSON="${EMITTER_ADDRESSES_JSON:-[\"0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\"]}"
  AXELAR_IBC_RECEIVER="${AXELAR_IBC_RECEIVER:-juno1axelaribc000000000000000000000000000000}"
  AXELAR_SOURCE_ADDRESSES_JSON="${AXELAR_SOURCE_ADDRESSES_JSON:-[\"0x1234567890abcdef1234567890abcdef12345678\"]}"
  CONTRACT_ADDR="${CONTRACT_ADDR:-juno1contract0000000000000000000000000000000}"
  CODE_ID="${CODE_ID:-1}"
else
  if ! command -v junod >/dev/null 2>&1; then
    echo "ERRO: binário 'junod' não encontrado no PATH" >&2
    exit 1
  fi
  if [[ ! -f "${WASM_PATH}" ]]; then
    echo "ERRO: artefato WASM não encontrado em ${WASM_PATH}; execute RUSTFLAGS=\"-Dwarnings -C link-arg=--allow-undefined -C target-cpu=mvp\" cargo build --locked --profile wasm-release --target wasm32-unknown-unknown -p receipt-anchor" >&2
    exit 1
  fi
  if [[ -z "${ADMIN_ADDR}" ]]; then
    ADMIN_ADDR="$(junod keys show "${ADMIN_KEY}" -a)"
  fi
  if [[ -z "${ALLOWED_RELAYERS_JSON}" || -z "${EMITTER_ADDRESSES_JSON}" ]]; then
    echo "ERRO: defina ALLOWED_RELAYERS_JSON e EMITTER_ADDRESSES_JSON" >&2
    exit 1
  fi
fi

INIT_MSG=$(cat <<EOF
{"admin":"${ADMIN_ADDR}","allowed_relayers":${ALLOWED_RELAYERS_JSON},"emitter_addresses":${EMITTER_ADDRESSES_JSON},"rate_limit":{"max_receipts_per_epoch":100,"epoch_duration_secs":3600},"axelar_gmp":{"ibc_receiver":"${AXELAR_IBC_RECEIVER}","allowed_source_chains":${AXELAR_SOURCE_CHAINS_JSON},"allowed_source_addresses":${AXELAR_SOURCE_ADDRESSES_JSON},"trust_declaration":{"validator_set_size":50,"voting_model":"quadratic_voting","quorum_numerator":2,"quorum_denominator":3,"axelar_chain_id":"${AXELAR_CHAIN_ID}","cw_hooks_enabled":false}}}
EOF
)

echo "==> 1. Publicando artefato WASM ReceiptAnchor em ${JUNO_CHAIN_ID}"
run_cmd junod tx wasm store "${WASM_PATH}" \
  --from "${ADMIN_KEY}" \
  --chain-id "${JUNO_CHAIN_ID}" \
  --node "${JUNO_NODE}" \
  --gas auto --gas-adjustment 1.3 --gas-prices "${GAS_PRICES}" -y

echo "==> 2. Instanciando contrato ReceiptAnchor (cw_hooks desabilitado)"
run_cmd junod tx wasm instantiate "${CODE_ID:?defina CODE_ID após wasm store}" \
  "${INIT_MSG}" \
  --from "${ADMIN_KEY}" \
  --admin "${ADMIN_ADDR}" \
  --label "${CONTRACT_LABEL}" \
  --chain-id "${JUNO_CHAIN_ID}" \
  --node "${JUNO_NODE}" \
  --gas auto --gas-adjustment 1.3 --gas-prices "${GAS_PRICES}" -y

echo "==> 3. Registrando contrato no módulo x/feepay com wallet_limit = ${WALLET_LIMIT}"
run_cmd junod tx feepay register "${CONTRACT_ADDR:?defina CONTRACT_ADDR após instantiate}" "${WALLET_LIMIT}" \
  --from "${ADMIN_KEY}" \
  --chain-id "${JUNO_CHAIN_ID}" \
  --node "${JUNO_NODE}" \
  --gas auto --gas-adjustment 1.3 --gas-prices "${GAS_PRICES}" -y

echo "==> 4. Aplicando limite explícito de carteira (wallet_limit = ${WALLET_LIMIT}) via update-wallet-limit"
run_cmd junod tx feepay update-wallet-limit "${CONTRACT_ADDR}" "${WALLET_LIMIT}" \
  --from "${ADMIN_KEY}" \
  --chain-id "${JUNO_CHAIN_ID}" \
  --node "${JUNO_NODE}" \
  --gas auto --gas-adjustment 1.3 --gas-prices "${GAS_PRICES}" -y

echo "==> 5. Financiando saldo patrocinador limitado em x/feepay (${SPONSOR_FUND_AMOUNT})"
run_cmd junod tx feepay fund "${CONTRACT_ADDR}" "${SPONSOR_FUND_AMOUNT}" \
  --from "${ADMIN_KEY}" \
  --chain-id "${JUNO_CHAIN_ID}" \
  --node "${JUNO_NODE}" \
  --gas auto --gas-adjustment 1.3 --gas-prices "${GAS_PRICES}" -y

echo "==> Implantação e configuração x/feepay concluídas para ${CONTRACT_ADDR} em ${JUNO_CHAIN_ID}."
