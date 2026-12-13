# AGI-N1 Stage 0 — Subárvore Foundry (M0 + M1 — Verifiable Walking Skeleton)

Subárvore Foundry isolada do **Stage 0 (M0 + M1)** da **AGI-N1** em `rafael-arkhe/arkhe-chain` (vinculada ao loop `yo_uKT58g84`).

Esta subárvore reutiliza integralmente os contratos canônicos da AGIEVM (`@agievm/ISignatureVerifier.sol`, `@agievm/ECDSAVerifier.sol` baseado em OpenZeppelin `ECDSA` sem `ecrecover` direto, e `@agievm/ModelRegistry.sol`) e os submódulos Git fixados em `contracts/agievm/lib/`, sem duplicação.

## Contratos Implementados (`contracts/agi-n1/`)

- **`AgiN1Types.sol`**:
  - Biblioteca `AgiN1ReasonCodes` com os códigos canônicos: `APPROVED`, `REJECTED_INVALID_SIGNATURE`, `REJECTED_SAFETY_VETO`, `REJECTED_POLICY_VIOLATION`, `REJECTED_INSUFFICIENT_EVIDENCE` e `REJECTED_INDETERMINATE`.
  - Estruturas do Estágio 0 (`Proposal`, `SafetyDecision`, `SealedReceipt`, `GateDecision`, `IModelVersionRegistry`, `IAgiN1SafetyPlane`) e do Estágio 1 (`HumanDecisionType`, `HumanDecisionInput`, `HumanDecisionRecord`, `N1EpisodeRecord`, `IN1EpisodeAnchor`).
- **`N1EpisodeAnchor.sol` (Estágio 1)**:
  - Estende o esquema de ancoragem compondo `@agievm/WormGraphReceiptAnchor.sol` (sem duplicar a árvore MMR) para vincular hash de proposta N1, `consent_scope` e decisão humana assinada (`HumanDecision`) verificada via `ISignatureVerifier`.
  - Rejeita fail-closed recibos não finalizados ou assinaturas humanas inválidas; dados pessoais brutos nunca entram on-chain.
- **`ModelVersionRegistry.sol` (Estágio 0 + Estágio 3)**:
  - Adaptador de versionamento exato (`model_name` + `model_version`) que compõe o `ModelRegistry` canônico da AGIEVM como `gateAdapter`.
  - Expõe `registerModel`, `pin`, `promote`, `resolve`, `resolvePinned`, `pinnedVersionOf`, `activeVersionOf` e consultas de histórico append-only (`versionHistoryCount`, `versionHistoryAt`), preservando integralmente o replay histórico.
  - Rejeita strings vazias e aliases mutáveis (`latest`, `current`, `stable`, `prod`, `production`, `default`, `canary`, `staging`, `head`, `main`).
- **`SafetyPlane.sol` (`AgiN1SafetyPlane` e `AgiN1Stage3SafetyPlane` — Estágio 0 + Estágio 3)**:
  - Contrato independente (portão **G2**) que expõe `evaluate(Proposal) returns (SafetyDecision)`.
  - No Estágio 3 (`strictPrivacyGuard = true` / `AgiN1Stage3SafetyPlane`), expande a proteção com guarda de PII bruto no payload (`containsRawPiiPattern`) e validação obrigatória de `consent_scope` (registro ativo, não expirado, não revogado, compatível com `action_type` e autorização explícita para PII).
- **`ActionGate.sol` (`AgiN1ActionGate`)**:
  - Expõe `evaluate(Proposal, bytes signature) returns (GateDecision)` impondo os portões **G1 → G2 → G3 → G4** em ordem estrita e modo **fail-closed**.

## Suítes de Testes (`test/agi-n1/`)

- **`test/agi-n1/AgiN1Stage0.t.sol`**: 13 testes de baseline do Estágio 0 (M1).
- **`test/agi-n1/AgiN1Stage1To3.t.sol`**: testes Foundry cobrindo ancoragem MMR + `HumanDecision` (Estágio 1), guarda de PII e `consent_scope` (Estágio 3) e ciclo `pin`/`promote`/`resolve` com integridade de replay histórico (Estágio 3).

## ABIs Publicados (`contracts/agi-n1/abi/`)

Os arquivos `contracts/agi-n1/abi/*.abi.json` e `contracts/agi-n1/abi/manifest.json` publicam as interfaces canônicas (`solc 0.8.28`, `evm_version = "cancun"`, `via_ir = true`) consumidas pelo repositório `rafael-arkhe/quadratic-agi` sem duplicação de código Solidity:

| Contrato | Arquivo ABI | `SHA-256` (JSON canônico minificado) |
| --- | --- | --- |
| `AgiN1ActionGate` (`ActionGate.sol`) | `abi/AgiN1ActionGate.abi.json` | `4208c700c287223381cb786b7e7ea6d815c548fabbf3d02263d1c122716d9b6a` |
| `AgiN1SafetyPlane` (`SafetyPlane.sol`) | `abi/AgiN1SafetyPlane.abi.json` | `936129e791b68e8072e0e15fc78fae2e2c855c88932f304ae51008af9e35690c` |
| `AgiN1Stage3SafetyPlane` (`SafetyPlane.sol`) | `abi/AgiN1Stage3SafetyPlane.abi.json` | `936129e791b68e8072e0e15fc78fae2e2c855c88932f304ae51008af9e35690c` |
| `ModelVersionRegistry` (`ModelVersionRegistry.sol`) | `abi/ModelVersionRegistry.abi.json` | `fcc690285bc4b61b69791cf3403f2bac6d62eed218ce39169f8abfeb4897f83f` |
| `N1EpisodeAnchor` (`N1EpisodeAnchor.sol`) | `abi/N1EpisodeAnchor.abi.json` | `e2c1249a2d00f5e9defd71f21dee9967330757a9bf6830ce552af356dfea5a81` |

## Fora de Escopo deste PR

Os itens abaixo estão explicitamente **fora de escopo** desta entrega (Stage 0 M0 + M1):

- **M2 (Cliente Python em `rafael-arkhe/quadratic-agi`):** integração off-chain consumindo as ABIs publicadas será entregue em PR separado no repositório `quadratic-agi`.
- **M4 (Teste Fork na Arbitrum Sepolia):** verificação fork contra redes externas não faz parte deste PR.
