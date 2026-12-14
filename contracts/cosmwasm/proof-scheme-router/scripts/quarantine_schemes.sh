#!/usr/bin/env bash
set -euo pipefail

# Passo de migração emergencial de governança CosmWasm para quarentena de esquemas de prova.
# Invoca `ExecuteMsg::SyncProofPolicySnapshot` no contrato espelho `proof-scheme-router` com um
# snapshot assinado pelo hub EVM revogando os três esquemas:
#   - PROOF_SCHEME_BN254_GROTH16
#   - PROOF_SCHEME_BLS12_381_GROTH16
#   - PROOF_SCHEME_PQ_STARK_HASH

JUNO_CHAIN_ID="${JUNO_CHAIN_ID:-uni-7}"
JUNO_NODE="${JUNO_NODE:-https://rpc.uni.junonetwork.io:443}"
GAS_PRICES="${GAS_PRICES:-0.025ujunox}"
EVM_HUB_CHAIN_ID="${EVM_HUB_CHAIN_ID:-42161}"
EVM_HUB_CONTRACT="${EVM_HUB_CONTRACT:-0x0000000000000000000000000000000000000000}"
SNAPSHOT_NONCE="${SNAPSHOT_NONCE:-1}"
ISSUED_AT="${ISSUED_AT:-$(date +%s)}"
EXPIRES_AT="${EXPIRES_AT:-$((ISSUED_AT + 3600))}"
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

build_sync_msg() {
  local sig_b64="$1"
  cat <<EOF
{"sync_proof_policy_snapshot":{"signature":"${sig_b64}","snapshot":{"evm_hub_chain_id":${EVM_HUB_CHAIN_ID},"evm_hub_contract":"${EVM_HUB_CONTRACT}","target_chain_id":"${JUNO_CHAIN_ID}","snapshot_nonce":${SNAPSHOT_NONCE},"issued_at":${ISSUED_AT},"expires_at":${EXPIRES_AT},"scheme_policies":[{"scheme_id":"PROOF_SCHEME_BN254_GROTH16","backend":"bn254_groth16","status":"revoked","sunset_timestamp":${ISSUED_AT},"requires_tee_co_attestation":true,"pinned_image_id_hex":""},{"scheme_id":"PROOF_SCHEME_BLS12_381_GROTH16","backend":"bls12381_groth16","status":"revoked","sunset_timestamp":${ISSUED_AT},"requires_tee_co_attestation":true,"pinned_image_id_hex":""},{"scheme_id":"PROOF_SCHEME_PQ_STARK_HASH","backend":"pq_hash_stark","status":"revoked","sunset_timestamp":${ISSUED_AT},"requires_tee_co_attestation":true,"pinned_image_id_hex":""}],"model_bindings":[]}}}
EOF
}

if [[ "$DRY_RUN" == "true" ]]; then
  CONTRACT_ADDR="${PROOF_SCHEME_ROUTER_ADDR:-<PROOF_SCHEME_ROUTER_ADDR>}"
  RELAYER_KEY="${RELAYER_KEY:-${GOVERNANCE_KEY:-<RELAYER_KEY>}}"
  SIG_B64="${HUB_SNAPSHOT_SIGNATURE_B64:-<HUB_SNAPSHOT_SIGNATURE_B64>}"
  msg="$(build_sync_msg "${SIG_B64}")"
  echo "DRY_RUN: chain_id=${JUNO_CHAIN_ID}, node=${JUNO_NODE}, contract=${CONTRACT_ADDR}, from=${RELAYER_KEY}"
  echo "junod tx wasm execute \"${CONTRACT_ADDR}\" '${msg}' --from \"${RELAYER_KEY}\" --chain-id \"${JUNO_CHAIN_ID}\" --node \"${JUNO_NODE}\" --gas auto --gas-adjustment 1.3 --gas-prices \"${GAS_PRICES}\" -y"
  exit 0
fi

: "${RELAYER_KEY:?Defina RELAYER_KEY com a conta emissora da transação no nó Juno}"
: "${PROOF_SCHEME_ROUTER_ADDR:?Defina PROOF_SCHEME_ROUTER_ADDR com o endereço do contrato proof-scheme-router}"
: "${HUB_SNAPSHOT_SIGNATURE_B64:?Defina HUB_SNAPSHOT_SIGNATURE_B64 com a assinatura Ed25519 (base64) emitida pelo hub EVM}"

msg="$(build_sync_msg "${HUB_SNAPSHOT_SIGNATURE_B64}")"
echo "Sincronizando snapshot de quarentena em ${PROOF_SCHEME_ROUTER_ADDR} (${JUNO_CHAIN_ID})..."
junod tx wasm execute "$PROOF_SCHEME_ROUTER_ADDR" "$msg" \
  --from "$RELAYER_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices "$GAS_PRICES" -y

echo "Quarentena CosmWasm concluída: snapshot de revogação dos três esquemas sincronizado."
