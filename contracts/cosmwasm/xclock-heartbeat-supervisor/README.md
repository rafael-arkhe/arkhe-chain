# `xclock-heartbeat-supervisor` — Supervisor de Liveness Juno `x/clock` v2 (ADR-020)

Contrato CosmWasm isolado responsável por emitir ticks determinísticos de liveness no EndBlocker do módulo nativo **`x/clock` v2** da rede **Juno**, alimentando o relayer off-chain (em `rafael-arkhe/quadratic-agi`) que atualiza `SafetyPlane.recordHeartbeat` e `AegisSafetyPlane.recordHeartbeat` na camada AGIEVM.

## Garantias de Arquitetura

- **Escrita única `O(1)` no EndBlocker**: `SudoMsg::ClockEndBlock { hash }` realiza exatamente uma leitura e uma escrita no item `HEARTBEAT_STATE` (`tick_count`, `last_block_height`, `last_block_time`, `last_hash`), sem loops, sem coleções dinâmicas e sem submensagens — mantendo o consumo muito abaixo do teto de **100.000 gas/contrato** (meta `<= 40.000 gas`).
- **Prevenção de jail permanente (`SudoMsg::Unjail {}`)**: implementa `SudoMsg::Unjail {}` e a consulta somente leitura `QueryMsg::GetCapabilities {}`, bloqueando `junod tx clock register-contract` por meio de `scripts/pre_register_check.sh` até que os testes unitários e o benchmark na CosmWasm VM confirmem recuperação bem-sucedida.
- **Exclusão de `cw-hooks`**: conforme [ADR-020](../../../docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md), a integração com `cw-hooks` é proibida no curto prazo devido à neutralização pela Juno Prop 380 (`gas=1, failure=1, max=1`).

## Interface do Contrato

### `InstantiateMsg`
```json
{
  "admin": "juno1admin...",
  "max_gas_budget": 100000
}
```

### `SudoMsg`
```json
{ "clock_end_block": { "hash": "<hex_block_hash>" } }
{ "unjail": {} }
```

### `QueryMsg`
```json
{ "get_heartbeat": {} }
{ "get_capabilities": {} }
{ "get_config": {} }
```

## Compilação, Benchmark e Portão de Pré-Registro

```bash
cd contracts/cosmwasm/xclock-heartbeat-supervisor

# 1. Testes unitários e cw-multi-test
cargo test --lib

# 2. Benchmark real de gás na CosmWasm VM + verificação Sudo(unjail) no WASM compilado
cargo build --release --target wasm32-unknown-unknown --lib
cargo test --test gas_benchmark -- --nocapture

# 3. Portão automatizado antes de `junod tx clock register-contract`
bash scripts/pre_register_check.sh --dry-run
```

## Recuperação de Jail na Juno

Caso o contrato seja preso (*jailed*) pelo módulo `x/clock` v2, o operador executa:

```bash
junod tx clock unjail "$CONTRACT_ADDR" \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujuno -y
```

Assim que o supervisor retomar os ticks, o relayer posta um heartbeat atualizado em `SafetyPlane.recordHeartbeat` (ou `AegisSafetyPlane.recordHeartbeat`) e a execução no `ActionGate` e na `AgiN1GateFacade` é restabelecida automaticamente.
