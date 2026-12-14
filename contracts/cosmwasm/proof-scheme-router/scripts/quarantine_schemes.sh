#!/usr/bin/env bash
set -euo pipefail

# Passo de migração emergencial de governança CosmWasm para quarentena de esquemas de prova.
# Invoca `ExecuteMsg::RevokeScheme` no contrato `proof-scheme-router` para os três esquemas:
#   - PROOF_SCHEME_BN254_GROTH16
#   - PROOF_SCHEME_BLS12_381_GROTH16
#   - PROOF_SCHEME_PQ_STARK_HASH

JUNO_CHAIN_ID="${JUNO_CHAIN_ID:-uni-7}"
JUNO_NODE="${JUNO_NODE:-https://rpc.uni.junonetwork.io:443}"
GAS_PRICES="${GAS_PRICES:-0.025ujunox}"
DRY_RUN="false"

for arg in "$@"; do
  case "$arg" in
    --dry-run)
      DRY_RUN="true"
      ;;
    *)
      echo "FAIL_CLOSED: argumento desconhecido: $arg" >&2
      exit 2
      ;;
  esac
done

SCHEMES=(
  "PROOF_SCHEME_BN254_GROTH16"
  "PROOF_SCHEME_BLS12_381_GROTH16"
  "PROOF_SCHEME_PQ_STARK_HASH"
)

if [[ "$DRY_RUN" == "true" ]]; then
  CONTRACT_ADDR="${PROOF_SCHEME_ROUTER_ADDR:-<PROOF_SCHEME_ROUTER_ADDR>}"
  GOV_KEY="${GOVERNANCE_KEY:-<GOVERNANCE_KEY>}"
  echo "DRY_RUN: chain_id=${JUNO_CHAIN_ID}, node=${JUNO_NODE}, contract=${CONTRACT_ADDR}, from=${GOV_KEY}"
  for scheme in "${SCHEMES[@]}"; do
    msg="{\"revoke_scheme\":{\"scheme_id\":\"${scheme}\"}}"
    echo "junod tx wasm execute \"${CONTRACT_ADDR}\" '${msg}' --from \"${GOV_KEY}\" --chain-id \"${JUNO_CHAIN_ID}\" --node \"${JUNO_NODE}\" --gas auto --gas-adjustment 1.3 --gas-prices \"${GAS_PRICES}\" -y"
  done
  exit 0
fi

: "${GOVERNANCE_KEY:?Defina GOVERNANCE_KEY com a conta de governança autorizada do proof-scheme-router}"
: "${PROOF_SCHEME_ROUTER_ADDR:?Defina PROOF_SCHEME_ROUTER_ADDR com o endereço do contrato proof-scheme-router}"

for scheme in "${SCHEMES[@]}"; do
  msg="{\"revoke_scheme\":{\"scheme_id\":\"${scheme}\"}}"
  echo "Revogando esquema ${scheme} em ${PROOF_SCHEME_ROUTER_ADDR} (${JUNO_CHAIN_ID})..."
  junod tx wasm execute "$PROOF_SCHEME_ROUTER_ADDR" "$msg" \
    --from "$GOVERNANCE_KEY" \
    --chain-id "$JUNO_CHAIN_ID" \
    --node "$JUNO_NODE" \
    --gas auto --gas-adjustment 1.3 --gas-prices "$GAS_PRICES" -y
done

echo "Quarentena CosmWasm concluída: todos os três esquemas foram revogados."
