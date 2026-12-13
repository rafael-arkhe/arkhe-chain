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

Inclui os 7 testes obrigatórios do M1 (além de testes complementares de cobertura de borda):

1. `test_g1_invalid_signature_rejects`
2. `test_g2_safety_veto_blocks_approval`
3. `test_g3_policy_violation_rejects`
4. `test_g4_empty_evidence_rejects`
5. `test_indeterminate_on_unavailable_dependency`
6. `test_receipt_contains_model_version`
7. `test_safety_veto_hash_in_receipt`

## Como Executar Localmente

```bash
# 1. Inicializar os submódulos Foundry fixados (compartilhados com contracts/agievm)
git submodule update --init --recursive contracts/agievm/lib/openzeppelin-contracts contracts/agievm/lib/forge-std

# 2. Compilar e executar toda a suíte AGI-N1 Stage 0
cd contracts/agi-n1
forge build --force
forge test -vv
```

## Hashes Canônicos de ABI (`keccak256` e `SHA-256`)

Calculados sobre o JSON canônico minificado do campo `abi` (`json.dumps(abi, separators=(",", ":"), sort_keys=True)` em UTF-8, `solc 0.8.28`, `evm_version = "cancun"`, `via_ir = true`). Os consumidores (incluindo o copiloto Python e o verificador independente em `rafael-arkhe/quadratic-agi`) devem referenciar os artefatos `AgiN1ActionGate.json` e `AgiN1SafetyPlane.json`, evitando qualquer ambiguidade com `ActionGate.json` de `contracts/agievm`.

| Contrato | Artefato ABI | `keccak256` | `SHA-256` |
| --- | --- | --- | --- |
| `AgiN1ActionGate` (`AgiN1ActionGate.sol`) | `out/AgiN1ActionGate.sol/AgiN1ActionGate.json` | `0xf95449087998275fe6daab5f2ff4126a83ca48b6bfcb180239b5487b2d838b24` | `4208c700c287223381cb786b7e7ea6d815c548fabbf3d02263d1c122716d9b6a` |
| `AgiN1SafetyPlane` (`AgiN1SafetyPlane.sol`) | `out/AgiN1SafetyPlane.sol/AgiN1SafetyPlane.json` | `0x60326ee07ebe7e61384825fe19e2e435cb73a36f52f7e889adf954837fa0edc8` | `d3d6590190f74a8eebd473bbd0d9fad3fcfe64bccfb38a18c819d2dc738e3b7e` |
| `ModelVersionRegistry` (`ModelVersionRegistry.sol`) | `out/ModelVersionRegistry.sol/ModelVersionRegistry.json` | `0x69e58de8eb9bbdcdf783e944c1799263e5a79b0732a431af866558785deef2a0` | `a8570b0ee94df85d7e360ce066b967639f581ec16266dc2c50122b316457b513` |

## Fora de Escopo deste PR

Os itens abaixo estão explicitamente **fora de escopo** desta entrega (Stage 0 M0 + M1):

- **M2 (Cliente Python em `rafael-arkhe/quadratic-agi`):** integração off-chain consumindo as ABIs publicadas será entregue em PR separado no repositório `quadratic-agi`.
- **M4 (Teste Fork na Arbitrum Sepolia):** verificação fork contra redes externas não faz parte deste PR.
