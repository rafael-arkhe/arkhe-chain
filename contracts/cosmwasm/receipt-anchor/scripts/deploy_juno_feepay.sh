#!/usr/bin/env bash
# Script de implantação do contrato CosmWasm ReceiptAnchor na Juno com x/feepay
# e imposição explícita de wallet_limit = 100 via `junod tx feepay update-wallet-limit`.
#
# Uso:
#   ./deploy_juno_feepay.sh [--dry-run]
#
# Variáveis obrigatórias (fora de --dry-run ou com valores padrão em --dry-run):
#   JUNO_CHAIN_ID      (padrão: uni-7; mainnet: juno-1)
#   JUNO_NODE          (padrão: https://rpc.uni.junonetwork.io:443)
#   ADMIN_KEY          (padrão: arkhe-admin)
#   RELAYER_ADDR       (endereço bech32 do relayer autorizado)
#   EMITTER_PUBKEY_HEX (chave pública secp256k1 do emissor ActionGate em hex)
#   WASM_ARTIFACT      (padrão: <workspace_root>/target/wasm32-unknown-unknown/wasm-release/receipt_anchor.wasm)
#   FEEPAY_FUND_AMOUNT (padrão: 10000000ujunox)
#   WALLET_LIMIT       (deve ser 100 em testnet e mainnet)
#
# Compilação a partir da raiz do workspace:
#   RUSTFLAGS="-Dwarnings -C link-arg=--allow-undefined -C target-cpu=mvp" \
#     cargo build --locked --profile wasm-release --target wasm32-unknown-unknown -p receipt-anchor

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"
CARGO_TARGET_DIR_EFFECTIVE="${CARGO_TARGET_DIR:-${WORKSPACE_ROOT}/target}"

DRY_RUN=false
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=true
fi

JUNO_CHAIN_ID="${JUNO_CHAIN_ID:-uni-7}"
JUNO_NODE="${JUNO_NODE:-https://rpc.uni.junonetwork.io:443}"
ADMIN_KEY="${ADMIN_KEY:-arkhe-admin}"
GAS_PRICES="${GAS_PRICES:-0.025ujunox}"
FEEPAY_FUND_AMOUNT="${FEEPAY_FUND_AMOUNT:-10000000ujunox}"
WALLET_LIMIT="${WALLET_LIMIT:-100}"
RATE_LIMIT_MAX_RECEIPTS="${RATE_LIMIT_MAX_RECEIPTS:-100}"
RATE_LIMIT_WINDOW_SECS="${RATE_LIMIT_WINDOW_SECS:-3600}"
WASM_ARTIFACT="${WASM_ARTIFACT:-${CARGO_TARGET_DIR_EFFECTIVE}/wasm32-unknown-unknown/wasm-release/receipt_anchor.wasm}"

# Guarda fail-closed: exige wallet_limit = 100 em testnet (uni-7) e mainnet (juno-1).
if [[ "$WALLET_LIMIT" != "100" ]]; then
  echo "ERRO: WALLET_LIMIT deve ser exatamente 100 para limitar exposição do x/feepay (obtido: $WALLET_LIMIT)." >&2
  exit 1
fi

run_cmd() {
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

if [[ "$DRY_RUN" == "true" ]]; then
  ADMIN_ADDR="${ADMIN_ADDR:-juno1admin0000000000000000000000000000000000}"
  RELAYER_ADDR="${RELAYER_ADDR:-juno1relayer00000000000000000000000000000000}"
  EMITTER_PUBKEY_HEX="${EMITTER_PUBKEY_HEX:-0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798}"
  CODE_ID="${CODE_ID:-1}"
  CONTRACT_ADDR="${CONTRACT_ADDR:-juno1contract0000000000000000000000000000000}"
else
  command -v junod >/dev/null 2>&1 || {
    echo "ERRO: binário junod não encontrado no PATH." >&2
    exit 1
  }
  ADMIN_ADDR="${ADMIN_ADDR:-$(junod keys show "$ADMIN_KEY" -a)}"
  : "${RELAYER_ADDR:?Defina RELAYER_ADDR com o endereço bech32 do relayer autorizado}"
  : "${EMITTER_PUBKEY_HEX:?Defina EMITTER_PUBKEY_HEX com a chave pública secp256k1 do emissor}"
fi

INIT_MSG=$(printf '{"admin":"%s","allowed_relayers":["%s"],"emitter_addresses":["%s"],"rate_limit":{"max_receipts_per_epoch":%s,"epoch_duration_secs":%s}}' \
  "$ADMIN_ADDR" "$RELAYER_ADDR" "$EMITTER_PUBKEY_HEX" "$RATE_LIMIT_MAX_RECEIPTS" "$RATE_LIMIT_WINDOW_SECS")

echo "==> 1. Publicando bytecode WASM ($WASM_ARTIFACT) em $JUNO_CHAIN_ID..."
run_cmd junod tx wasm store "$WASM_ARTIFACT" \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices "$GAS_PRICES" -y

if [[ "$DRY_RUN" != "true" ]]; then
  : "${CODE_ID:?Defina CODE_ID após confirmar o tx wasm store}"
fi

echo "==> 2. Instanciando ReceiptAnchor (code_id=$CODE_ID)..."
run_cmd junod tx wasm instantiate "$CODE_ID" "$INIT_MSG" \
  --from "$ADMIN_KEY" \
  --admin "$ADMIN_ADDR" \
  --label "arkhe-receipt-anchor" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices "$GAS_PRICES" -y

if [[ "$DRY_RUN" != "true" ]]; then
  : "${CONTRACT_ADDR:?Defina CONTRACT_ADDR após confirmar a instanciação}"
fi

echo "==> 3. Registrando contrato no módulo x/feepay (wallet_limit=$WALLET_LIMIT)..."
run_cmd junod tx feepay register "$CONTRACT_ADDR" "$WALLET_LIMIT" \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices "$GAS_PRICES" -y

echo "==> 4. Aplicando limite explícito por carteira via junod tx feepay update-wallet-limit ($WALLET_LIMIT)..."
run_cmd junod tx feepay update-wallet-limit "$CONTRACT_ADDR" "$WALLET_LIMIT" \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices "$GAS_PRICES" -y

echo "==> 5. Financiando saldo patrocinador do contrato no x/feepay ($FEEPAY_FUND_AMOUNT)..."
run_cmd junod tx feepay fund "$CONTRACT_ADDR" "$FEEPAY_FUND_AMOUNT" \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices "$GAS_PRICES" -y

echo "Concluído: ReceiptAnchor ($CONTRACT_ADDR) configurado em $JUNO_CHAIN_ID com x/feepay wallet_limit=$WALLET_LIMIT."
