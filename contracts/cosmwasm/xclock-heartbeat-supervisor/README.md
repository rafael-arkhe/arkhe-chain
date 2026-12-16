# Supervisor CosmWasm `x/clock` v2 (`xclock-heartbeat-supervisor`)

Contrato CosmWasm isolado em `rafael-arkhe/arkhe-chain` para supervisão de vivacidade na Juno via módulo `x/clock` v2 (ADR-020).

## Garantias

- **EndBlocker `O(1)` limitado**: `SudoMsg::ClockEndBlock { hash }` realiza exatamente uma leitura e uma gravação de armazenamento (`HEARTBEAT_STATE`), sem loops, sem vetores dinâmicos e sem submensagens externas, operando muito abaixo do limite de 100.000 gás/contrato da Juno `x/clock` v2 (meta `<= 40.000` gás).
- **Recuperação `Sudo(unjail)` obrigatória**: implementa `SudoMsg::Unjail {}` e expõe `QueryMsg::JailRecoveryCapability {}` para verificação automatizada antes de `junod tx clock register-contract`.
- **Integração com `ActionGate.sol`**: relayers autorizados propagam `(last_block_height, last_block_time, proofHash)` para `ActionGate.recordHeartbeat`, permitindo falha fechada (`REJECTED_INDETERMINATE`) em caso de prisão silenciosa ou atraso acima de `heartbeatTtlSeconds`.

## Verificação Pré-Registro (Fail-Closed)

Antes de registrar o contrato na Juno (`junod tx clock register-contract`), instale o toolchain Rust legado `1.88.0` (necessário para vincular `wasmer-vm 4.3.7` / `__rust_probestack` em `cosmwasm-vm 2.3.0`, sobrescrevível via `COSMWASM_VM_TOOLCHAIN`) e execute:

```bash
rustup toolchain install 1.88.0 --profile minimal --target wasm32-unknown-unknown
./contracts/cosmwasm/xclock-heartbeat-supervisor/scripts/verify_preregistration.sh
```
