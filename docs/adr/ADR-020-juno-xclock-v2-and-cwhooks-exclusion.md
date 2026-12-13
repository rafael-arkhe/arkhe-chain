# ADR-020 — Supervisão de Liveness via Juno `x/clock` v2, Heartbeat TTL na AGIEVM e Exclusão de `cw-hooks`

Data: 13/12/2026. Estado: aceito e implementado.

## Contexto

O ecossistema Arkhe exige garantias determinísticas de *liveness* e integridade temporal (alinhadas ao invariante constitucional `INV-ARKHE-10` — *Bounded Epoch & Temporal Freshness* e `INV-ARKHE-03` — *Fail-Closed By Default*). Para manter supervisão periódica e à prova de silêncio entre a camada CosmWasm (Juno) e os portões de segurança EVM (`SafetyPlane.sol` e `AegisSafetyPlane.sol` em `contracts/agievm`), foram avaliados dois mecanismos nativos da rede Juno:

1. **Módulo `x/clock` v2**: invoca contratos CosmWasm registrados no `EndBlocker` com `SudoMsg::ClockEndBlock { hash }`, aplicando teto estrito de **100.000 gas por contrato** e mecanismo de *jailing* automático caso o contrato falhe ou exceda o orçamento de gás, exigindo suporte explícito a `SudoMsg::Unjail {}` para recuperação.
2. **Módulo `cw-hooks`**: permite registrar contratos em ganchos de eventos de staking/governança, porém sob os parâmetros aprovados na **Juno Governance Proposal 380 (Prop 380)** foi restringido a **`gas=1, failure=1, max=1`** (orçamento de 1 unidade de gás, tolerância a 1 falha e limite máximo de 1 contrato/gancho), inviabilizando qualquer execução determinística de produção no curto prazo.

Adicionalmente, caso o contrato supervisor em Juno seja suspenso (*jailed*), ou caso o relayer off-chain pare de propagar batimentos (*heartbeats*) para a AGIEVM, o plano de segurança EVM não pode degradar para aprovação silenciosa (*fail-open*).

## Decisão

### 1. Adoção do Supervisor `x/clock` v2 em Crate CosmWasm Isolado

Criar o contrato canônico `xclock-heartbeat-supervisor` em `rafael-arkhe/arkhe-chain:contracts/cosmwasm/xclock-heartbeat-supervisor/`, isolado do workspace Rust raiz (`[workspace].exclude` em `Cargo.toml`) e registrado em `architecture-registry.toml` sob `[domain_crates.xclock-heartbeat-supervisor]`:

- **`SudoMsg::ClockEndBlock { hash: String }`**: executa exatamente uma escrita `O(1)` no estado (`HEARTBEAT_STATE`: `tick_count`, `last_block_height`, `last_block_time`, `last_hash`), sem loops, sem coleções dinâmicas, sem `SubMsg` e com validação estrita de monotonicidade de altura/tempo e tamanho de hash (`1..=128` bytes).
- **Orçamento de gás**: estritamente `< 100_000` gas (meta operacional `<= 40_000` gas), verificado de forma automatizada em `tests/gas_benchmark.rs` sobre o artefato WASM real (`wasm32-unknown-unknown` otimizado via `wasm-opt`) na `cosmwasm-vm` (execução fria e quente medida em `~28,8M–31,7M` pontos de VM, equivalente a `1` SDK gas puro na VM, preservando ampla folga para o custo de escrita IAVL do Cosmos SDK).

### 2. Exigência de `SudoMsg::Unjail {}` e Gate Automatizado de Pré-Registro

Todo contrato registrado em `x/clock` v2 deve implementar `SudoMsg::Unjail {}` e consultas somente leitura de capacidades (`QueryMsg::GetCapabilities {}`, `QueryMsg::GetHeartbeat {}`, `QueryMsg::GetConfig {}`).

Antes de qualquer transmissão de `junod tx clock register-contract`, é obrigatório executar o gate automatizado `contracts/cosmwasm/xclock-heartbeat-supervisor/scripts/pre_register_check.sh`, que bloqueia o registro caso:
- os testes unitários de `SudoMsg::Unjail {}` falhem;
- a compilação/otimização WASM falhe; ou
- o benchmark em `cosmwasm-vm` exceda o teto de 100.000 gas ou a meta de 40.000 gas, ou falhe ao invocar `SudoMsg::Unjail {}` no bytecode compilado.

### 3. Heartbeat TTL Fail-Closed em `SafetyPlane.sol` e `AegisSafetyPlane.sol`

Estender ambos os planos de segurança canônicos em `contracts/agievm/src/` com estado e validação determinística de frescor de *heartbeat*:

- **Armazenamento**: `heartbeatEnforced`, `heartbeatTtlSeconds`, `lastHeartbeatTimestamp`, `lastHeartbeatBlockHeight`, `heartbeatRelayer`.
- **Administração**: `setHeartbeatConfig(bool enforced, uint64 ttlSeconds)` e `setHeartbeatRelayer(address relayer)` restritos ao administrador (`admin` / `owner`), exigindo `ttlSeconds > 0` quando `enforced == true`.
- **Relayer**: `recordHeartbeat(uint64 junoHeight, uint64 junoTimestamp, bytes32 proofHash)` restrito ao `heartbeatRelayer`, rejeitando altura não estritamente monotônica (`StaleHeartbeatHeight`), `proofHash == bytes32(0)` ou `junoTimestamp == 0` (`InvalidHeartbeat`), e registrando `block.timestamp` como âncora temporal de frescor na EVM.
- **Avaliação fail-closed**:
  - Em `SafetyPlane.isActionAllowed`, a verificação de frescor ocorre imediatamente após o veto permanente (`SAFETY_VETO`) e o disjuntor (`REJECTED_CIRCUIT_BREAKER`).
  - Em `AegisSafetyPlane._checkAction`, ocorre imediatamente após a verificação de `paused`.
  - Quando `heartbeatEnforced == true` e nenhum *heartbeat* válido foi registrado ou `block.timestamp - lastHeartbeatTimestamp > heartbeatTtlSeconds`, o portão retorna `(false, ReasonCodes.REJECTED_INDETERMINATE)`.
- **Invariante de ABI do `ActionGate`**: `contracts/agievm/src/ActionGate.sol` e `contracts/agievm/abi/ActionGate.json` permanecem **inalterados byte a byte**; apenas `abi/SafetyPlane.json` e `abi/manifest.json` são regenerados via `contracts/agievm/scripts/export_abis.py`.

### 4. Exclusão Formal de Curto Prazo de `cw-hooks` (Juno Prop 380)

Fica **explicitamente excluída** qualquer integração, crate, contrato ou dependência de `cw-hooks` em `rafael-arkhe/arkhe-chain` e `rafael-arkhe/quadratic-agi` no curto prazo:

- **Motivo técnico**: sob a **Juno Governance Proposal 380 (Prop 380)**, os parâmetros do módulo `cw-hooks` estão travados em **`gas=1, failure=1, max=1`**. Com `gas=1` não há orçamento executável para lógica CosmWasm real; `failure=1` e `max=1` eliminam margem operacional e resiliência multi-contrato.
- **Guarda automatizada de CI**: a exclusão é registrada em `architecture-registry.toml` sob `[excluded_integrations.juno-cw-hooks]` e aplicada em modo *fail-closed* por `scripts/check_architecture_registry.py` (com cobertura de regressão em `scripts/tests/test_architecture_registry.py`), rejeitando qualquer crate, caminho ou referência de código-fonte que tente introduzir `cw-hooks` (permitindo menções apenas na documentação arquitetural autorizada: este ADR e `quadratic-agi/docs/ARCHITECTURE.md`).

## Alternativas Consideradas

| Alternativa | Motivo da escolha / rejeição |
|---|---|
| Adotar `cw-hooks` na Juno | Rejeitada no curto prazo: Juno Prop 380 restringe o módulo a `gas=1, failure=1, max=1`, tornando-o não executável para supervisão de produção. |
| Usar `x/clock` v2 sem `SudoMsg::Unjail {}` | Rejeitada: qualquer erro transitório no `EndBlocker` colocaria o contrato em *jail* permanente sem caminho determinístico de recuperação. |
| Degradar *heartbeat* vencido para *fail-open* na EVM | Rejeitada: viola `INV-ARKHE-03` (*Fail-Closed By Default*) e `INV-ARKHE-10` (*Bounded Epoch & Temporal Freshness*). |
| Alterar `ActionGate.sol` para ler o *heartbeat* diretamente | Rejeitada: quebra a fronteira de responsabilidade do `SafetyPlane` e alteraria a ABI congelada de `ActionGate.json`. |
| `x/clock` v2 + `SudoMsg::Unjail` + Heartbeat TTL no `SafetyPlane` + guarda CI contra `cw-hooks` | **Aceita**: entrega liveness determinístico `< 100k` gas, recuperação segura via `Unjail`, contenção fail-closed via `ReasonCodes.REJECTED_INDETERMINATE` e proteção automatizada em CI. |

## Consequências e Critérios de Revisão

- **Positivas**:
  - Supervisão contínua em Juno dentro do teto do `EndBlocker` com folga > 60% sobre a meta de 40.000 gas.
  - Queda do supervisor Juno ou do relayer off-chain resulta em bloqueio automático na AGIEVM (`ReasonCodes.REJECTED_INDETERMINATE`) assim que o TTL expira, sem intervenção manual.
  - Impossibilidade de introdução acidental de `cw-hooks` em PRs futuros graças ao bloqueio em `check_architecture_registry.py`.
- **Operacionais**:
  - O relayer off-chain (em `quadratic-agi`) deve ser operado com intervalo de envio significativamente menor que `heartbeatTtlSeconds` para evitar falsos bloqueios por latência de bloco.
  - `heartbeatEnforced` inicia como `false` por padrão para compatibilidade retroativa com implantações existentes, devendo ser ativado após o provisionamento do `heartbeatRelayer` e do primeiro `recordHeartbeat`.
- **Condição de reavaliação de `cw-hooks`**:
  - Esta exclusão só poderá ser revogada por um novo ADR após proposta de governança na Juno elevar os limites de `cw-hooks` acima de `gas=1, failure=1, max=1`, acompanhada de benchmark de gás e auditoria de isolamento de falhas.
