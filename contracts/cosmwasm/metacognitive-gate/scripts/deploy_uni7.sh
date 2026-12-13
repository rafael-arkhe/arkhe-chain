#!/usr/bin/env bash
set -euo pipefail

# Script de deploy piloto do CosmWasm MetacognitiveGate na testnet Juno `uni-7`.
# Rejeita estritamente `juno-1` (mainnet sem deploy confirmado) e qualquer `codeId != 69`
# para `agent-registry`.

JUNO_CHAIN_ID="${JUNO_CHAIN_ID:-uni-7}"
AGENT_REGISTRY_CODE_ID="${AGENT_REGISTRY_CODE_ID:-69}"
JUNO_NODE="${JUNO_NODE:-https://rpc.uni.junonetwork.io:443}"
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

if [[ "$JUNO_CHAIN_ID" != "uni-7" ]]; then
  echo "FAIL_CLOSED: cadeia '${JUNO_CHAIN_ID}' rejeitada; este piloto é estritamente restrito a 'uni-7' (juno-1 bloqueada)." >&2
  exit 1
fi

if [[ "$AGENT_REGISTRY_CODE_ID" != "69" ]]; then
  echo "FAIL_CLOSED: agent-registry codeId '${AGENT_REGISTRY_CODE_ID}' rejeitado; o piloto exige estritamente codeId 69." >&2
  exit 1
fi

if [[ "$DRY_RUN" == "true" ]]; then
  echo "OK: validação piloto aprovada (chain_id=${JUNO_CHAIN_ID}, agent_registry_code_id=${AGENT_REGISTRY_CODE_ID}, node=${JUNO_NODE})."
  exit 0
fi

: "${ADMIN_KEY:?Defina ADMIN_KEY para envio da transação na uni-7}"
: "${DAODAO_ADDR:?Defina DAODAO_ADDR na uni-7}"
: "${AGENTS_DAO_ADDR:?Defina AGENTS_DAO_ADDR na uni-7}"
: "${AGENT_REGISTRY_ADDR:?Defina AGENT_REGISTRY_ADDR (codeId 69) na uni-7}"
: "${TASK_LEDGER_ESCROW_ADDR:?Defina TASK_LEDGER_ESCROW_ADDR na uni-7}"
: "${TARGET_EVM_CHAIN_ID:?Defina TARGET_EVM_CHAIN_ID}"
: "${TARGET_EVM_BRIDGE_RECEIVER:?Defina TARGET_EVM_BRIDGE_RECEIVER}"
: "${INITIAL_MODEL_HASH:?Defina INITIAL_MODEL_HASH}"
: "${WASM_ARTIFACT:=artifacts/metacognitive_gate.wasm}"

if [[ ! -f "$WASM_ARTIFACT" ]]; then
  echo "FAIL_CLOSED: artefato WASM não encontrado em '${WASM_ARTIFACT}'." >&2
  exit 1
fi

echo "Publicando '${WASM_ARTIFACT}' na Juno ${JUNO_CHAIN_ID}..."
junod tx wasm store "$WASM_ARTIFACT" \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y
