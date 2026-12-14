# `MetacognitiveGate` CosmWasm (Piloto Juno `uni-7`)

Contrato CosmWasm responsável pela governança nativa de promoção de modelos na testnet **Juno `uni-7`**, validando mandatos duplos de **DAODAO** e **Agents DAO**, consultando diretamente `agent-registry` (`codeId 69`) e `task-ledger`/`escrow`, aplicando os invariantes de ponto fixo **MG-1 a MG-7** em paridade com `MetacognitiveGate.sol` e emitindo payloads cross-chain para o receptor EVM `Uni7BridgeReceiver.sol`.

## Escopo Piloto Estrito (`uni-7` e `codeId 69`)

- A instanciação e toda execução falham fechado se `chain_id != "uni-7"` (incluindo rejeição explícita de `juno-1`).
- O contrato `agent-registry` é verificado via `query_wasm_contract_info` exigindo estritamente `code_id == 69`.

## Fluxo de Avaliação (`ExecuteMsg::EvaluateAndPromote`)

1. Valida `chain_id == "uni-7"` e `agent-registry.code_id == 69`.
2. Consulta nativamente DAODAO e Agents DAO (`DaoMandateQuery::GetMandate`) para o par exato `(proposal_id, model_hash_after)`. Caso qualquer mandato esteja ausente, revogado ou expirado, registra `REJECTED_NO_MANDATE` no ledger e **não emite** mensagem cross-chain.
3. Consulta `agent-registry` (`codeId 69`) e `task-ledger`/`escrow` na `uni-7` para confirmar agente ativo/não revogado, confiança mínima e ausência de disputa/slashing.
4. Aplica os invariantes MG-1 a MG-7 em aritmética inteira de ponto fixo (`1_000_000`).
5. Em caso de aprovação, atualiza o estado anti-replay, registra a entrada append-only no ledger e emite o evento `arkhe_cross_chain_promote` com `bridge_nonce` monotônico e vinculação ao `target_evm_chain_id` e `target_evm_bridge_receiver`.

## Testes Locais

```bash
cd contracts/cosmwasm/metacognitive-gate
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
bash scripts/deploy_uni7.sh --dry-run
```
