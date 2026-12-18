# ADR-021 — Matriz de Domínios dos Guardian AIs (`ALPHA`, `BETA`, `GAMMA`) e Plano de Remoção de `onlyGuardianOrWarden`

Data: 18/12/2026. Estado: proposto (pré-requisito para o PR de especialização de domínios).

## Contexto

No contrato canônico `contracts/agievm/src/SafetyPlane.sol`, a hierarquia L7 (`IGuardianHierarchy.sol`) define três papéis tipados de Guardian AI (`ALPHA`, `BETA`, `GAMMA`) além do `Warden Triumvirate` (`WARDEN`, quórum 2-de-3).

Com o PR de governança administrativa 2-de-3, o ponto único de falha do endereço `admin` unilateral pós-bootstrap foi eliminado para as cinco mutações críticas (`setGuardianAi`, `setAuthorizedGate`, `setSignatureVerifier`, `setActivePolicy` e `setHeartbeatConfig`), e os clientes off-chain (`agievm-client` em Python e `SafetyPlaneEvmClient` / `arkhe-safety-gateway` em Rust) passaram a expor escrita para `HOLD` e recuperação 2-de-3.

Contudo, todas as funções de contenção imediata (`tripCircuitBreaker`, `pauseModel`, `placeProposalHold`, `revokeAuthorizedAttendant` e `revokeConsentScope`) ainda compartilham o modificador plano `onlyGuardianOrWarden`, sem segregação de domínio entre `ALPHA`, `BETA` e `GAMMA`. Restringir `onlyGuardianOrWarden` sem alinhamento prévio de governança e atualização dos operadores off-chain quebraria chamadores atuais de contenção de emergência.

## Decisão

### 1. Matriz Explícita de Permissões por Domínio L7

Cada Guardian AI tipado passa a deter autoridade exclusiva de contenção (*fail-closed* imediato, sem quórum) no seu domínio operacional, enquanto o `Warden Triumvirate` mantém autoridade de contenção de último recurso (qualquer membro `WARDEN`) e autoridade exclusiva de recuperação e governança sob quórum 2-de-3:

| Operação em `SafetyPlane.sol` | `ALPHA` (Segurança Sistêmica / Disjuntor) | `BETA` (Integridade de Modelos e Propostas) | `GAMMA` (Conformidade LGPD, PII e Atendentes) | `WARDEN` (1 membro) | `Warden Triumvirate` (quórum 2-de-3) |
| --- | :---: | :---: | :---: | :---: | :---: |
| `tripCircuitBreaker()` | Permitido | Negado | Negado | Permitido | N/A (imediato) |
| `pauseModel(bytes32)` | Permitido | Permitido | Negado | Permitido | N/A (imediato) |
| `placeProposalHold(bytes32,bytes32)` | Permitido | Permitido | Permitido | Permitido | N/A (imediato) |
| `revokeAuthorizedAttendant(address)` | Negado | Negado | Permitido | Permitido | N/A (imediato) |
| `revokeConsentScope(bytes32)` | Negado | Negado | Permitido | Permitido | N/A (imediato) |
| `recordSignedSafetyVeto(...)` | Negado | Negado | Negado | Permitido (assinado) | Irreversível |
| `disarmCircuitBreaker()` | Negado | Negado | Negado | Apenas aprova | **Obrigatório** |
| `unpauseModel(bytes32)` | Negado | Negado | Negado | Apenas aprova | **Obrigatório** |
| `releaseProposalHold(bytes32)` | Negado | Negado | Negado | Apenas aprova | **Obrigatório** |
| `rotateWarden(uint8,address)` | Negado | Negado | Negado | Apenas aprova | **Obrigatório** |
| `setGuardianAi` / `setAuthorizedGate` / `setSignatureVerifier` / `setActivePolicy` / `setHeartbeatConfig` (pós-bootstrap) | Negado | Negado | Negado | Apenas aprova | **Obrigatório** |

Racional de cada domínio:

- **`ALPHA` (Contenção Sistêmica e Liveness):** controla o disjuntor global (`tripCircuitBreaker`), pausa emergencial de modelo (`pauseModel`) e `placeProposalHold` em resposta a falhas críticas de infraestrutura, perda de vivacidade ou divergência de sombra L8.
- **`BETA` (Integridade Cognitiva e de Execução):** controla `pauseModel` e `placeProposalHold` em resposta a anomalias de modelo, violações de política Aegis ou falhas de verificação formal L9, sem capacidade de acionar disjuntor global unilateralmente.
- **`GAMMA` (Conformidade Regulatória, LGPD e Supervisão Humana):** controla `revokeAuthorizedAttendant`, `revokeConsentScope` e `placeProposalHold` em resposta a exposição de PII, revogação de consentimento ou violações do Decreto 13.135/2026, sem capacidade de acionar disjuntor global ou pausar modelos fora do seu escopo.
- **`WARDEN` (Triumvirate):** qualquer Warden preserva contenção imediata em todos os domínios (evitando deadlock se um Guardian AI estiver comprometido ou offline), e qualquer recuperação ou mutação administrativa pós-bootstrap exige 2 de 3 aprovações via `approveRecoveryAction`.

### 2. Escopo Exato e Critério de Remoção de `onlyGuardianOrWarden` no PR Subsequente

Este ADR fixa o contrato de migração obrigatório para o PR de follow-up (dono: governança L7 / `contracts/agievm`):

1. **Pré-requisitos antes do merge do PR de follow-up:**
   - Aprovação formal deste ADR-021 por segurança e governança.
   - Confirmação de que os operadores off-chain (`arkhe-safety-gateway`, `agievm-client` e runbooks de incidentes) já operam com chaves distintas atribuídas a `ALPHA`, `BETA` e `GAMMA`.
2. **Alterações obrigatórias em `contracts/agievm/src/SafetyPlane.sol` (delete-first):**
   - **Remover completamente** o modificador plano `onlyGuardianOrWarden` de `SafetyPlane.sol`.
   - Substituir por modificadores restritos ao domínio:
     - `onlyAlphaOrWarden` em `tripCircuitBreaker()`.
     - `onlyAlphaOrBetaOrWarden` em `pauseModel(bytes32)`.
     - `onlyGammaOrWarden` em `revokeAuthorizedAttendant(address)` e `revokeConsentScope(bytes32)`.
     - Manter verificação explícita de papel (`ALPHA`, `BETA`, `GAMMA` ou `WARDEN`) em `placeProposalHold(bytes32,bytes32)`.
   - Avaliar a deprecação ou documentação explícita de `isGuardianOrWarden(address)` em `IGuardianHierarchy.sol` como consulta agregada de leitura (sem autoridade de escrita cruzada).
3. **Testes negativos obrigatórios no PR de follow-up (`AegisSafetyPlane.t.sol`):**
   - `BETA` e `GAMMA` devem reverter com `Unauthorized()` ao chamar `tripCircuitBreaker()`.
   - `GAMMA` deve reverter com `Unauthorized()` ao chamar `pauseModel(bytes32)`.
   - `ALPHA` e `BETA` devem reverter com `Unauthorized()` ao chamar `revokeAuthorizedAttendant(address)` e `revokeConsentScope(bytes32)`.
   - `ALPHA`, `BETA`, `GAMMA` e qualquer `WARDEN` continuam autorizados a chamar `placeProposalHold(bytes32,bytes32)`.
   - Regenerar e sincronizar `SafetyPlane.json` via `export_abis.py` caso haja mudança de ABI.

## Consequências

- **Segurança em camadas:** o comprometimento de um único Guardian AI (`BETA` ou `GAMMA`) deixa de permitir parada global do sistema (`tripCircuitBreaker`) ou revogação cruzada de escopos fora do seu domínio.
- **Zero regressão imediata:** a entrega em duas etapas (quórum 2-de-3 no `admin` + clientes L7 agora; especialização de domínios após aprovação do ADR-021) evita interromper pipelines de contenção de emergência já em operação.
- **Rastreabilidade de dono:** a remoção de `onlyGuardianOrWarden` possui critério objetivo de aceite, matriz vinculante e conjunto exato de testes negativos para o PR subsequente.
