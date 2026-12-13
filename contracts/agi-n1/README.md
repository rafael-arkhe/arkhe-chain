# AGI-N1 Stage 0 — Subárvore Foundry (M0 + M1 — Verifiable Walking Skeleton)

Subárvore Foundry isolada do **Stage 0 (M0 + M1)** da **AGI-N1** em `rafael-arkhe/arkhe-chain` (vinculada ao loop `yo_uKT58g84`).

Esta subárvore reutiliza integralmente os contratos canônicos da AGIEVM (`@agievm/ISignatureVerifier.sol`, `@agievm/ECDSAVerifier.sol` baseado em OpenZeppelin `ECDSA` sem `ecrecover` direto, e `@agievm/ModelRegistry.sol`) e os submódulos Git fixados em `contracts/agievm/lib/`, sem duplicação.

## Contratos Implementados (`contracts/agi-n1/`)

- **`AgiN1Types.sol`**:
  - Biblioteca `AgiN1ReasonCodes` com os códigos canônicos: `APPROVED`, `REJECTED_INVALID_SIGNATURE`, `REJECTED_SAFETY_VETO`, `REJECTED_POLICY_VIOLATION`, `REJECTED_INSUFFICIENT_EVIDENCE`, `REJECTED_INDETERMINATE`, `REJECTED_MODEL_NOT_PINNED` e `REJECTED_COMPLIANCE_VIOLATION`.
  - Estruturas `Proposal`, `ComplianceContext` (LGPD + Decreto 13.135/2026), `SafetyDecision`, `SealedReceipt` (schema único N1 com `consent_scope`, `pii_commitment`, `regulatory_trail_hash` e `pinned_model_id`), `GateDecision`, `HumanDecisionRecord` e interfaces `IModelVersionRegistry`, `IAgiN1SafetyPlane` e `IAgiN1SafetyPlaneCompliance`.
- **`ModelVersionRegistry.sol`**:
  - Adaptador de versionamento exato (`model_name` + `model_version`) que compõe o `ModelRegistry` canônico da AGIEVM como `gateAdapter`.
  - Expõe ciclo completo `registerModel(modelName, modelVersion, modelAddress)`, `pin(modelName, modelVersion)`, `unpin(modelName)`, `promote(modelName, modelVersion)`, `resolve(modelName, modelVersion)` e `resolveGovernance(modelName, modelVersion)`.
  - Rejeita strings vazias, aliases mutáveis (`latest`, `current`, `stable`, `prod`, `production`, `default`, `canary`, `staging`, `head`, `main`) e drift para versões divergentes quando há `pin` ativo.
- **`AgiN1SafetyPlane.sol` (`AgiN1SafetyPlane`)**:
  - Contrato independente (portão **G2**) que expõe `evaluate(Proposal)` e `evaluateCompliance(Proposal, ComplianceContext)`.
  - Emite veto assinado não sobrescrevível (`SAFETY_VETO` em modo *fail-closed*) para risco excedido, ação fora da lista de permissão, PII exposto sem consentimento, PII proibido ou não sanitizado, `consent_scope` revogado/expirado/não concedido e ausência de supervisão humana do Decreto 13.135/2026.
  - Suporta registro opcional de assinatura ECDSA do `safetySigner` validada via `ISignatureVerifier` (sem `ecrecover` direto).
- **`AgiN1ActionGate.sol` (`AgiN1ActionGate`)**:
  - Expõe `evaluate(Proposal, bytes signature)` e `evaluateWithCompliance(Proposal, ComplianceContext, bytes signature)` impondo **G1 → G2 → G3 → G4** em ordem estrita e modo *fail-closed*.
  - Emite `ReceiptSealed` e `ReceiptComplianceSealed`, selando vínculo imutável a `consent_scope`, `pii_commitment`, `regulatory_trail_hash` e `pinned_model_id` já no Estágio 1 sem migração posterior.
- **`WormGraphN1Anchor.sol`**:
  - Compõe `@agievm/WormGraphReceiptAnchor.sol` sem duplicá-lo para ancorar recibos N1 aprovados e episódios `HumanDecision` assinados exclusivamente por atendentes humanos via `ISignatureVerifier`.
  - Propostas vetadas (PII proibido ou consentimento revogado) nunca podem ser ancoradas nem gerar `HumanDecision`.

## Suítes de Testes (`test/agi-n1/`)

- `test/agi-n1/AgiN1Stage0.t.sol` (13 testes do Stage 0 — M0 + M1)
- `test/agi-n1/AgiN1GovernanceCompliance.t.sol` (7 testes de governança N1 `pin`/`promote`/`resolve`, guarda de PII *fail-closed*, `consent_scope`, conformidade M6 e ancoragem WormGraph N1 + `HumanDecision`)

- **`test/agi-n1/AgiN1Stage0.t.sol`**: 13 testes de baseline do Estágio 0 (M1).
- **`test/agi-n1/AgiN1Stage1To3.t.sol`**: testes Foundry cobrindo ancoragem MMR + `HumanDecision` (Estágio 1), guarda de PII e `consent_scope` (Estágio 3) e ciclo `pin`/`promote`/`resolve` com integridade de replay histórico (Estágio 3).

## ABIs Publicados (`contracts/agi-n1/abi/`)

Os arquivos `contracts/agi-n1/abi/*.abi.json`, `contracts/agi-n1/abi/stages-manifest.json` e `contracts/agi-n1/abi/manifest.json` (validado por `scripts/export_abis.py --check`) publicam as interfaces canônicas (`solc 0.8.28`, `evm_version = "cancun"`, `via_ir = true`) consumidas pelo repositório `rafael-arkhe/quadratic-agi` sem duplicação de código Solidity:

```bash
# 1. Inicializar os submódulos Foundry fixados (compartilhados com contracts/agievm)
git submodule update --init --recursive contracts/agievm/lib/openzeppelin-contracts contracts/agievm/lib/forge-std

# 2. Compilar e executar toda a suíte AGI-N1 (Estágios 0 a 3)
cd contracts/agi-n1
forge build --force
forge test -vv --no-match-path "**/fork/*"
```

## Hashes Canônicos de ABI (`SHA-256`)

Calculados sobre o JSON canônico minificado do campo `abi` (`json.dumps(abi, separators=(",", ":"), sort_keys=True)` em UTF-8, `solc 0.8.28`, `evm_version = "cancun"`, `via_ir = true`). Os consumidores (incluindo o copiloto Python e o verificador independente em `rafael-arkhe/quadratic-agi`) devem referenciar os artefatos abaixo evitando ambiguidade com `ActionGate.json` de `contracts/agievm`.

| Contrato | Arquivo ABI | `SHA-256` (JSON canônico minificado) |
| --- | --- | --- |
| `AgiN1ActionGate` (`AgiN1ActionGate.sol`) | `abi/AgiN1ActionGate.abi.json` | `4208c700c287223381cb786b7e7ea6d815c548fabbf3d02263d1c122716d9b6a` |
| `AgiN1SafetyPlane` (`AgiN1SafetyPlane.sol`) | `abi/AgiN1SafetyPlane.abi.json` | `936129e791b68e8072e0e15fc78fae2e2c855c88932f304ae51008af9e35690c` |
| `AgiN1Stage3SafetyPlane` (`AgiN1SafetyPlane.sol`) | `abi/AgiN1Stage3SafetyPlane.abi.json` | `936129e791b68e8072e0e15fc78fae2e2c855c88932f304ae51008af9e35690c` |
| `ModelVersionRegistry` (`ModelVersionRegistry.sol`) | `abi/ModelVersionRegistry.abi.json` | `fcc690285bc4b61b69791cf3403f2bac6d62eed218ce39169f8abfeb4897f83f` |
| `N1EpisodeAnchor` (`N1EpisodeAnchor.sol`) | `abi/N1EpisodeAnchor.abi.json` | `e2c1249a2d00f5e9defd71f21dee9967330757a9bf6830ce552af356dfea5a81` |

## Fora de Escopo deste PR

Os itens abaixo estão explicitamente **fora de escopo** desta entrega (Stage 0 M0 + M1):

- **M2 (Cliente Python em `rafael-arkhe/quadratic-agi`):** integração off-chain consumindo as ABIs publicadas será entregue em PR separado no repositório `quadratic-agi`.
- **M4 (Teste Fork na Arbitrum Sepolia):** verificação fork contra redes externas não faz parte deste PR.
