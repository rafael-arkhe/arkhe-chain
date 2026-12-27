# ADR-020 — Supervisor Juno `x/clock` v2, TTL de Heartbeat no `SafetyPlane` e Exclusão de `cw-hooks`

Data: 13/12/2026. Estado: aceito e implementado.

## Contexto

Nos Pilares 3 e 4 da integração Arkhe–Juno, o ecossistema precisa detectar de forma determinística e *fail-closed* a perda de vivacidade (*liveness*) na rede Juno ou o aprisionamento silencioso (*jail*) de contratos automatizados. Até então:

1. `contracts/agievm/src/SafetyPlane.sol` (avaliado pelo `ActionGate.sol`) não impunha nenhum TTL (*Time-To-Live*) de heartbeat e nunca retornava `ReasonCodes.REJECTED_INDETERMINATE` diante de vivacidade expirada ou ausente.
2. Não havia contrato CosmWasm `x/clock` v2 com suporte verificado a `Sudo(unjail)` antes do registro on-chain. Na Juno `x/clock` v2, contratos que excedem o limite de **100.000 gás por contrato** no `EndBlocker` ou retornam erro são aprisionados permanentemente até recuperação explícita via `junod tx clock unjail`, que exige `SudoMsg::Unjail {}`.
3. A Proposta 380 da Juno (**Juno Prop 380**) neutralizou os parâmetros do módulo `cw-hooks` para **`gas=1, failure=1, max=1`**, tornando qualquer integração ou adaptador baseado em `cw-hooks` inviável em curto prazo.

## Decisão

### 1. Supervisor CosmWasm `x/clock` v2 (`contracts/cosmwasm/xclock-heartbeat-supervisor`)

- Manter o contrato canônico em `rafael-arkhe/arkhe-chain` (`contracts/cosmwasm/xclock-heartbeat-supervisor/`), integrado como membro do workspace Cargo raiz em `Cargo.toml` e registrado em `architecture-registry.toml` sob `[reserved_cosmwasm_contracts.xclock-heartbeat-supervisor]`. Não duplicar contratos CosmWasm ou Solidity em `arkhe-os` ou `arkhe-solana`.
- Implementar `SudoMsg::ClockEndBlock { hash: String }` com exatamente **uma leitura e uma gravação `O(1)`** de estado limitado (`HEARTBEAT_STATE`), armazenando `tick_count`, `last_block_height`, `last_block_time` e `last_hash` (tamanho máximo de 128 bytes), sem loops não limitados, sem vetores dinâmicos e sem submensagens externas, garantindo execução muito abaixo do teto de 100k gás/contrato (meta `<= 40k` gás em benchmarks da CosmWasm VM).
- Implementar `SudoMsg::Unjail {}` e consultas somente leitura `QueryMsg::HeartbeatState {}` e `QueryMsg::JailRecoveryCapability {}`.
- **Portão obrigatório pré-registro**: o comando `junod tx clock register-contract` só pode ser executado após aprovação automatizada de `contracts/cosmwasm/xclock-heartbeat-supervisor/scripts/verify_preregistration.sh`, que falha fechado caso `Sudo(unjail)` falhe ou `ClockEndBlock` ultrapasse o orçamento de gás.

### 2. Guarda Fail-Closed de TTL de Heartbeat no `SafetyPlane.sol`

- Manter em `contracts/agievm/src/SafetyPlane.sol` o estado `heartbeatEnforced`, `heartbeatTtlSeconds`, `lastHeartbeatTimestamp`, `lastHeartbeatBlockHeight`, `lastHeartbeatProofHash`, `heartbeatRelayer` e a constante `MAX_HEARTBEAT_FUTURE_SKEW_SECONDS = 30`, configuráveis exclusivamente por `onlyAdmin` (`setHeartbeatConfig`, `setHeartbeatRelayer`).
- Restringir `recordHeartbeat(uint64 junoHeight, uint64 junoTimestamp, bytes32 proofHash)` ao `heartbeatRelayer`, exigindo monotonicidade estrita de altura (`junoHeight > lastHeartbeatBlockHeight`), timestamp não decrescente e não nulo (`junoTimestamp >= lastHeartbeatTimestamp`), `proofHash != bytes32(0)` e desvio futuro limitado (`MAX_HEARTBEAT_FUTURE_SKEW_SECONDS = 30`), com clamping de `effectiveTs` para `nowTs` dentro dessa janela.
- Impor a guarda *fail-closed* em `SafetyPlane.isActionAllowed` (invocada por `SafetyPlane.evaluateAction` e pelo `ActionGate.sol` em `executeAction` e `executeTypedAction`), **após** `SAFETY_VETO` (`permanentSafetyVeto`) e `REJECTED_CIRCUIT_BREAKER` (`circuitBreakerTripped`), e **antes** de vetos legados, allowlist, rate limit, incremento de `lastNonce` ou chamada a `IChatModel.chat()`: quando `heartbeatEnforced == true` e `heartbeatTtlSeconds == 0`, `lastHeartbeatTimestamp == 0`, `lastHeartbeatBlockHeight == 0`, `block.timestamp < lastHeartbeatTimestamp` ou `block.timestamp - lastHeartbeatTimestamp > heartbeatTtlSeconds`, retornar `ReasonCodes.REJECTED_INDETERMINATE`.

### 3. Exclusão Explícita de `cw-hooks` (Juno Prop 380)

- **Não integrar nem criar adaptadores para `cw-hooks`** no horizonte de curto prazo em `rafael-arkhe/arkhe-chain` ou `rafael-arkhe/quadratic-agi`, pois a **Juno Prop 380** neutralizou `cw-hooks` em **`gas=1, failure=1, max=1`**.
- Registrar `[excluded_integrations.juno-cw-hooks]` em `architecture-registry.toml` e impor a política no validador `scripts/check_architecture_registry.py` (`architecture-registry-guard.yml`), bloqueando qualquer PR que introduza código ou dependências `cw-hooks` nos dois repositórios, enquanto permite referências normativas em documentação de ADR (`docs/adr/`, `docs/ARCHITECTURE.md`).

## Alternativas Rejeitadas

- **Integrar ou criar adaptadores para `cw-hooks` na Juno:** rejeitada porque a **Juno Prop 380** neutralizou o módulo em `gas=1, failure=1, max=1`, tornando qualquer uso em produção inviável e desperdiçando esforço de manutenção.
- **Registrar o contrato `x/clock` v2 sem suporte a `SudoMsg::Unjail {}` ou sem portão pré-registro de gás:** rejeitada porque ultrapassar 100.000 gás no `EndBlocker` aprisiona o contrato permanentemente sem rota de recuperação operacional.
- **Tratar ausência ou expiração de heartbeat no `SafetyPlane.sol` em modo *fail-open*:** rejeitada por permitir execução autônoma contínua sem supervisão de vivacidade da rede Juno.

## Premissas & Incertezas

- **Premissas verificadas:** `SudoMsg::ClockEndBlock` executa exatamente uma leitura e uma gravação `O(1)` (`<= 40k` gás frente ao teto de 100k), `verify_preregistration.sh` valida `Sudo(unjail)` antes do registro e `SafetyPlane.isActionAllowed` retorna `REJECTED_INDETERMINATE` preservando precedência de `SAFETY_VETO` e `REJECTED_CIRCUIT_BREAKER`.
- **Incertezas declaradas:** a confiabilidade operacional contínua depende da disponibilidade do `heartbeatRelayer`, de endpoints RPC da Juno e da manutenção dos parâmetros atuais do módulo `x/clock` v2 pela governança on-chain da Juno.

## Tensões / Paradoxos Aceitos

- **Paralisação segura (*fail-closed*) vs. disponibilidade contínua sob falhas de relayer/L1:** aceitamos interromper ações autônomas com `REJECTED_INDETERMINATE` diante de atraso do relayer, janela de skew excedida ou prisão do contrato `x/clock`, priorizando contenção determinística sobre disponibilidade sem supervisão.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** falha do `SafetyPlane.sol` em bloquear ações com heartbeat expirado/ausente, consumo de nonce ou chamada a `IChatModel.chat()` sob rejeição de vivacidade, ou mudança de governança da Juno que inviabilize `x/clock` v2 ou reative `cw-hooks` com orçamento sustentável.
- **Gatilho de revisão:** nova proposta de governança na Juno alterando parâmetros de `x/clock` ou `cw-hooks`, incidente de prisão (*jail*) ou falha de relayer em produção, ou revisão semestral em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Integração On-Chain Juno/EVM & Segurança AGIEVM (`contracts/cosmwasm` e `contracts/agievm`), com revisão semestral.

## Consequências

- Qualquer atraso de relayer, falta de heartbeat inicial, TTL zerado ou prisão silenciosa do contrato `x/clock` v2 na Juno interrompe a execução autônoma via `SafetyPlane.sol` (avaliado pelo `ActionGate.sol`) de forma determinística (`REJECTED_INDETERMINATE`), preservando a precedência de `SAFETY_VETO` e `REJECTED_CIRCUIT_BREAKER`, sem consumir nonces nem invocar modelos.
- Após um incidente de prisão na Juno, o operador executa `junod tx clock unjail`, o contrato retoma os ticks `EndBlocker`, o relayer registra um novo heartbeat monotônico no `SafetyPlane.sol` e o `ActionGate.sol` volta a aprovar ações sem necessidade de redeploy.
- A exclusão automatizada em CI evita trabalho desperdiçado em `cw-hooks` enquanto os parâmetros da Juno Prop 380 permanecerem em `gas=1, failure=1, max=1`.

## Contexto Geopolítico, Histórico e de Sistemas de Poder

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | Integração transfronteiriça entre duas redes públicas (Cosmos/Juno e EVM/Arbitrum) operando sob governanças descentralizadas fora de jurisdição estatal única. | Divergência normativa ou ordens judiciais contra operadores de relayers/RPCs interrompendo a sincronização de estado entre cadeias. | Semântica estritamente *fail-closed* (`REJECTED_INDETERMINATE`) no `SafetyPlane.sol`, preservando precedência não sobrescrevível de `SAFETY_VETO` e `REJECTED_CIRCUIT_BREAKER`. |
| **Adversários Estatais e Captura Institucional** | Captura de governança on-chain da Juno (como evidenciado pela neutralização de `cw-hooks` na Juno Prop 380), censura por validadores ou coerção do `heartbeatRelayer`. | Alteração unilateral de parâmetros da L1, aprisionamento silencioso (*jail*) do contrato ou bloqueio do relayer para manter ações autônomas rodando sem supervisão. | Exclusão de `cw-hooks` imposta em CI (`architecture-registry-guard.yml`), TTL estrito com monotonicidade de altura/timestamp e recusa automática diante de ausência ou expiração de heartbeat. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Dependência de infraestrutura RPC, relayers e módulos CosmWasm upstream (`x/clock` v2) sujeitos a sanções de infraestrutura, forks hostis ou cortes de orçamento de gás. | Indisponibilidade de endpoints RPC ou redução de teto de gás no `EndBlocker` levando o contrato ao aprisionamento permanente. | Execução `O(1)` limitada (`<= 40k` gás frente ao teto de 100k), portão pré-registro (`verify_preregistration.sh`) validando `Sudo(unjail)` e recuperação operacional sem redeploy. |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Assimetria de poder entre grandes detentores de stake/governança de L1 e aplicações dependentes de sua vivacidade e neutralidade crível. | Quebra unilateral do contrato social da L1 externa transferindo risco sistêmico para os usuários do runtime autônomo. | Autonomia defensiva do `SafetyPlane.sol`, que converte perda de vivacidade da L1 em recusa segura sem consumo de nonce nem invocação de `IChatModel.chat()`. |
