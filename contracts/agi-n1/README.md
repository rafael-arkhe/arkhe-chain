# AGI-N1 Stage 0 — Subárvore Foundry (M0 + M1 — Verifiable Walking Skeleton)

Subárvore Foundry isolada do **Stage 0 (M0 + M1)** da **AGI-N1** em `rafael-arkhe/arkhe-chain` (vinculada ao loop `yo_uKT58g84`).

Esta subárvore reutiliza integralmente os contratos canônicos da AGIEVM (`@agievm/ISignatureVerifier.sol`, `@agievm/ECDSAVerifier.sol` baseado em OpenZeppelin `ECDSA` sem `ecrecover` direto, e `@agievm/ModelRegistry.sol`) e os submódulos Git fixados em `contracts/agievm/lib/`, sem duplicação.

## Contratos Canônicos Reutilizados (`@agievm/`) e Contratos Específicos (`contracts/agi-n1/`)

- **`@agievm/AgiN1GateFacade.sol` (`AgiN1GateFacade`)**:
  - Fachada canônica AGI-N1 que expõe `computeSigningDigest(Proposal)`, `evaluateProposal(Proposal, bytes signature)` e `evaluateProposalWithCompliance(Proposal, ComplianceContext, bytes signature)` impondo **G1 → G2 → G3 → G4** em ordem estrita e modo *fail-closed*.
  - Emite `AgiN1ReceiptSealed`, selando vínculo imutável a `consent_scope`, `pii_commitment`, `regulatory_trail_hash` e `pinned_model_id` no schema único `SealedReceipt`.
- **`@agievm/SafetyPlane.sol` (`SafetyPlane`)**:
  - Contrato independente (portão **G2**) que expõe `evaluate(contextHash, actionType, riskScore, piiExposed, consentScope)` e `evaluateCompliance(contextHash, actionType, payload, riskScore, piiExposed, consentScope, compliance)`.
  - Emite veto assinado não sobrescrevível (`SAFETY_VETO` em modo *fail-closed*) para risco excedido, ação fora da lista de permissão, PII exposto sem consentimento, PII proibido ou não sanitizado (`containsRawPiiPattern`), `consent_scope` revogado/expirado/não concedido (`registerConsentScope` / `revokeConsentScope`) e ausência de supervisão humana do Decreto 13.135/2026.
- **`@agievm/ModelRegistry.sol` (`ModelRegistry`)**:
  - Registro canônico de versões exatas (`modelName` + `modelVersion`) com `registerModelVersion`, `pin`, `unpin`, `promote`, `resolve`, `resolvePinned`, `isPinned`, `versionHistoryCount` e `versionHistoryAt`.
  - Rejeita strings vazias, aliases mutáveis (`latest`, `current`, `stable`, `prod`, `production`, `default`, `canary`, `staging`, `head`, `main`) e drift para versões divergentes quando há `pin` ativo.
- **`contracts/agi-n1/AgiN1Types.sol`**:
  - Estrutura `HumanDecisionRecord` para decisões humanas de atendentes N1.
- **`contracts/agi-n1/WormGraphN1Anchor.sol`**:
  - Compõe `@agievm/WormGraphReceiptAnchor.sol` sem duplicá-lo para ancorar recibos N1 aprovados (`AgiN1GateFacade.SealedReceipt`) e episódios `HumanDecision` assinados exclusivamente por atendentes humanos via `ISignatureVerifier`.
- **`contracts/agi-n1/N1EpisodeAnchor.sol`**:
  - Ancoragem MMR append-only de episódios N1 com vínculo imutável a `HumanDecision`.

## Suítes de Testes (`tests/agi-n1/`)

- `tests/agi-n1/AgiN1Stage0.t.sol` — testes do Stage 0 (M0 + M1) sobre `AgiN1GateFacade`, `SafetyPlane` e `ModelRegistry`.
- `tests/agi-n1/ActionGateFailClosed.t.sol` — invariantes *fail-closed* e verificação de assinatura ECDSA low-s.
- `tests/agi-n1/ModelVersionRegistryMandatePromote.t.sol` — ciclo `registerModelVersion`/`pin`/`promote`/`resolve` e rejeição de aliases mutáveis.
- `tests/agi-n1/AgiN1GovernanceCompliance.t.sol` — conformidade M6 (LGPD + Decreto 13.135/2026), guarda de PII, `consent_scope` e ancoragem `WormGraphN1Anchor`.
- `tests/agi-n1/AgiN1Stage1To3.t.sol` — ancoragem MMR + `HumanDecision` (Estágio 1), guarda de PII e `consent_scope` (Estágio 3) e replay histórico `pin`/`promote`/`resolve`.
- `tests/agi-n1/fork/AgiN1Fork.t.sol` — validação fork em Arbitrum Sepolia sobre `DeployLocal.s.sol`.

## ABIs Publicados (`contracts/agi-n1/abi/`)

Os arquivos `contracts/agi-n1/abi/*.json` e o manifesto unificado `contracts/agi-n1/abi/manifest.json` (validados por `scripts/export_abis.py --check`) publicam as interfaces canônicas (`solc 0.8.28`, `evm_version = "cancun"`, `via_ir = true`) consumidas pelo repositório `rafael-arkhe/quadratic-agi` sem duplicação de código Solidity:

```bash
# 1. Inicializar os submódulos Foundry fixados (compartilhados com contracts/agievm)
git submodule update --init --recursive contracts/agievm/lib/openzeppelin-contracts contracts/agievm/lib/forge-std

# 2. Compilar e executar toda a suíte AGI-N1 (Estágios 0 a 3)
cd contracts/agi-n1
forge build --force
forge test -vv --no-match-path "**/fork/*"
```

## Hashes Canônicos de ABI (`SHA-256`)

Calculados sobre o JSON canônico minificado do campo `abi` (`json.dumps(abi, separators=(",", ":"), sort_keys=True)` em UTF-8, `solc 0.8.28`, `evm_version = "cancun"`, `via_ir = true`). Os consumidores (incluindo o copiloto Python e o verificador independente em `rafael-arkhe/quadratic-agi`) devem referenciar exclusivamente os artefatos abaixo:

<!-- BEGIN:AGI_N1_ABI_HASHES -->
| Contrato | Arquivo ABI | `SHA-256` (JSON canônico minificado) |
| --- | --- | --- |
| `AgiN1GateFacade` (`contracts/agievm/src/AgiN1GateFacade.sol`) | `abi/AgiN1GateFacade.json` | `dec7693d6848d8b23776ee28950a8b3bd66eaf72a79d4e9ea687f3b5f2ff430f` |
| `SafetyPlane` (`contracts/agievm/src/SafetyPlane.sol`) | `abi/SafetyPlane.json` | `82688829d1ef82c26c0e8a58ec82d7096985fff202fcfd9b684f29405c648d8b` |
| `ModelRegistry` (`contracts/agievm/src/ModelRegistry.sol`) | `abi/ModelRegistry.json` | `242e8b4f41b6337a96760ac811283742793631bcb478f017dcf14b7c962afecc` |
| `N1EpisodeAnchor` (`contracts/agi-n1/N1EpisodeAnchor.sol`) | `abi/N1EpisodeAnchor.json` | `77d2b79fcc95420eb383efd43182632ae99258ef37618ca73524c3b9311cbe3d` |
<!-- END:AGI_N1_ABI_HASHES -->

## Fora de Escopo deste PR

Os itens abaixo estão explicitamente **fora de escopo** desta entrega (Stage 0 M0 + M1):

- **M2 (Cliente Python em `rafael-arkhe/quadratic-agi`):** integração off-chain consumindo as ABIs publicadas será entregue em PR separado no repositório `quadratic-agi`.
- **M4 (Teste Fork na Arbitrum Sepolia):** verificação fork contra redes externas não faz parte deste PR.
