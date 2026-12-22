# Threat Model STRIDE — P2P, Consenso On-Chain, Bridges e Signatários

**Status:** Artefato canônico verificado mecanicamente em CI (`ops/multicloud/scripts/check_stride_threat_models.py`).  
**Escopo:** `p2p/crates/*` (`arkhe-afir`, `arkhe-openclaw`, `arkhe-omninode-client`, `arkhe-governance-journal`), `p2p/services/*` (`hyperspace-node`, `l4-governance-gateway`), `kernel/arkhe-chain`, `contracts/ArkheValidityBridge.sol`, `contracts/agievm` (`ActionGate.sol`, `IGuardianHierarchy.sol`, `SafetyPlane.sol`, `AegisPolicyRegistry.sol`, `ECDSAVerifier.sol`), `contracts/cosmwasm/xclock-heartbeat-supervisor`, `orchestration/arkhe-safety-gateway`, `integration/arkhe-crm-bridge` e superfícies cliente/relayer em `rafael-arkhe/quadratic-agi` (`packages/agievm-client` e `packages/arkhe-juno-relayer`).  
**Referências relacionadas:** [`docs/P2P-ARCHITECTURE-REVIEW.md`](../P2P-ARCHITECTURE-REVIEW.md) | [`docs/seguranca_chaves.md`](../seguranca_chaves.md) | [`docs/security/THREAT-MODEL-API-RAG-HTTP.md`](THREAT-MODEL-API-RAG-HTTP.md)

## 1. Superfície, Ativos e Fronteiras de Confiança

Este threat model consolida a superfície distribuída P2P, consenso e liquidação do kernel `arkhe-chain`, contratos inteligentes EVM/CosmWasm e a custódia/operação de signatários, clientes e relayers cross-chain.

- **Ativos protegidos:**
  - Chaves de assinatura Ed25519 (proponente/validador e remetente), chaves pós-quânticas ML-DSA-65 (`arkhe-afir`), e chaves de governança/multisig EVM (`ArkheValidityBridge.sol` e `contracts/agievm`).
  - Integridade do estado canônico da cadeia (`kernel/arkhe-chain`), tip de consenso BFT, snapshots (`AKGCHNS7`) e provas de inclusão MMR.
  - Recibos criptográficos `AFIR` (`arkhe-afir`) e integridade de chunks de tensores/artefatos (`arkhe-omninode-client`, CIDv1/BLAKE3).
  - Decisões fail-closed e hierarquia L7 dos contratos on-chain (`ActionGate.sol`, `IGuardianHierarchy.sol`, `SafetyPlane.sol` com domínios `GuardianRole` `ALPHA`/`BETA`/`GAMMA` e quórum administrativo 2-de-3 do `Warden Triumvirate` pós-bootstrap, `ECDSAVerifier.sol`, `AegisPolicyRegistry.sol`, `ArkheValidityBridge.sol` e `xclock-heartbeat-supervisor`).
  - Monotonicidade de checkpoints e proteção anti-rollback fail-closed do CRM Bridge (`integration/arkhe-crm-bridge/src/witness.rs::FileCheckpointWitness`).
  - Consistência de ancoragem, recuperação de envelope (`SafetyPlaneClient`, `EnvelopeRecoveryProof`), reconciliação de falhas e resiliência RPC fail-closed nos clientes/relayers (`orchestration/arkhe-safety-gateway/src/relayer.rs`, `quadratic-agi/packages/agievm-client` e `quadratic-agi/packages/arkhe-juno-relayer`).
- **Fronteiras de confiança:**
  1. Peers remotos não confiáveis -> `p2p/crates/l1-distribution/arkhe-omninode-client` (busca de chunks e verificação de CIDv1/BLAKE3).
  2. Provedores de inferência/dados -> `p2p/crates/l2-provenance/arkhe-afir` (recibos ML-DSA-65, separação de domínios e blindagem de salt).
  3. Validadores bizantinos -> `p2p/crates/l4-governance/arkhe-openclaw` e `kernel/arkhe-chain` (quórum BFT > 2/3, detecção de equivocação e parada `emergency.halt`).
  4. Relayers e clientes externos (`orchestration/arkhe-safety-gateway/src/relayer.rs`, `quadratic-agi/packages/arkhe-juno-relayer` e `quadratic-agi/packages/agievm-client`) -> contratos on-chain (`contracts/ArkheValidityBridge.sol`, `contracts/agievm`, `contracts/cosmwasm/xclock-heartbeat-supervisor`).
  5. Processo do nó / operador / armazenamento local -> material criptográfico de assinatura, testemunha anti-rollback fail-closed do CRM Bridge (`FileCheckpointWitness`) e política de contingência ZK (`hold_for_absent_verifier`).

## 2. Matriz STRIDE Verificável

| ID | Categoria STRIDE | Ponto de entrada | Mitigação / controle principal | Teste executável | Responsável |
|---|---|---|---|---|---|
| `P2P-S-01` | `Spoofing` | Mensagens de assinatura ECDSA/EIP-1271 (`contracts/agievm`), recibos `AFIR` ML-DSA-65 (`arkhe-afir`), handshake binário P2P v2 (`hyperspace-node`), contingência SLH-DSA L4 (`l4-governance-gateway`) e transações/blocos (`kernel/arkhe-chain`) | Verificação estrita de assinatura com low-s/v (`ECDSAVerifier.sol`), separação de domínio em `arkhe-afir`, cache anti-replay limitado (`HandshakeNonceCache`), política fail-closed de signatários SLH-DSA (`SlhDsaContingencyTrustPolicy`) e rejeição de proponente/remetente não autorizado em `kernel/arkhe-chain` | `contracts/agievm/test/EIP1271Verifier.t.sol`, `p2p/crates/l2-provenance/arkhe-afir/tests/afir_retrieval.rs`, `p2p/services/hyperspace-node/src/handshake.rs::test_handshake_nonce_cache_rejects_replay_and_prunes_after_expiry`, `p2p/services/l4-governance-gateway/tests/gateway_integration.rs`, `kernel/arkhe-chain/tests/c2_canonical_vote.rs` | Engenharia de Protocolo / Criptografia |
| `P2P-T-01` | `Tampering` | Chunks de rede (`arkhe-omninode-client`), propostas BFT (`arkhe-openclaw`), envelopes de contingência SLH-DSA L4 (`arkhe-governance-journal`), blocos/forks (`kernel/arkhe-chain`), liquidação ZK (`ArkheValidityBridge.sol`) e rollback/adulteração de checkpoints SQLite no CRM Bridge (`integration/arkhe-crm-bridge`) | Verificação content-addressed BLAKE3/CIDv1, quórum BFT estrito sem substituição silenciosa de fork, amarração de payload canônico SLH-DSA (`SlhDsaContingencyCanonicalPayload`), verificação de prova Groth16 antes de registrar `settledBlocks` e testemunha anti-rollback fail-closed (`FileCheckpointWitness` / `ERR_ROLLBACK_DETECTED`) | `p2p/crates/l1-distribution/arkhe-omninode-client/tests/libp2p_fetch.rs`, `p2p/crates/l4-governance/arkhe-openclaw/tests/golden_vectors.rs`, `p2p/services/l4-governance-gateway/tests/gateway_integration.rs`, `kernel/arkhe-chain/tests/c1_reorg.rs`, `kernel/arkhe-chain/tests/validity_bridge.rs`, `integration/arkhe-crm-bridge/tests/protocol_v2.rs` | Engenharia P2P / Smart Contracts |
| `P2P-R-01` | `Repudiation` | Submissão de recibos `AFIR`, pacotes de auditoria de cadeia, envelopes de contingência SLH-DSA L4 (`arkhe-governance-journal` / `l4-governance-gateway`) e eventos de reconciliação/replay (`kernel/arkhe-chain` e `arkhe-juno-relayer`) | Recibos assinados em domínio canônico (`arkhe-afir`), registro atômico e anti-replay persistido de contingência SLH-DSA (`verify_and_record_slh_dsa_contingency_atomic`, `with_slh_dsa_trust_policy`), `audit_bundle` verificável e `replay_log` determinístico com detecção de divergência | `p2p/crates/l2-provenance/arkhe-afir/tests/invariant_receipt_proofs.rs`, `p2p/crates/l4-governance/arkhe-governance-journal/src/lib.rs::test_slh_dsa_contingency_journal_blocks_replay_across_restarts`, `kernel/arkhe-chain/tests/audit_bundle.rs`, `kernel/arkhe-chain/tests/replay_log.rs` | Engenharia de Protocolo / Auditoria |
| `P2P-I-01` | `Information Disclosure` | Parâmetros de query string e metadados de requisição/resposta em `arkhe-afir::afir_retrieval` e exposição de chaves de signatário | Rejeição fail-closed de parâmetros de credencial (`token`, `apikey`, `api_key`, `access_token`), blindagem por salt BLAKE3 de 32 bytes e separação estrita de contexto | `p2p/crates/l2-provenance/arkhe-afir/tests/afir_retrieval.rs` | Engenharia de Criptografia / Segurança |
| `P2P-D-01` | `Denial of Service` | Saturação de mempool/limites de bloco (`kernel/arkhe-chain`), indisponibilidade ou lentidão de endpoints RPC/verificador ZK (`agievm-client` / `arkhe-juno-relayer`), e exaustão de gás ou ausência de heartbeat em `xclock-heartbeat-supervisor` | Limites determinísticos de mempool/bloco (`limits`), parada de emergência fail-closed (`emergency.halt`), contingência `hold_for_absent_verifier`, failover multi-endpoint com SLA de timeout (`RpcResiliencePolicy` 5s AGIEVM / `fallback_nodes` 10s Juno, zero retries em `REJECTED_*`/`SAFETY_VETO`/`WARDEN_HOLD`/`G_FAIL` via `_is_transient_rpc_error`) e `ClockEndBlock` O(1) com jail por TTL expirado | `kernel/arkhe-chain/tests/limits.rs`, `kernel/arkhe-chain/tests/halt.rs`, `kernel/arkhe-chain/tests/contingency.rs`, `contracts/cosmwasm/xclock-heartbeat-supervisor/tests/vm_gas_and_unjail.rs`, `contracts/cosmwasm/xclock-heartbeat-supervisor/tests/ttl_jail_envelope.rs`, `quadratic-agi/.../agievm-client/tests/test_rpc_resilience.py`, `quadratic-agi/.../arkhe-juno-relayer/tests/test_relayer_transports.py` | Engenharia de Protocolo / SRE |
| `P2P-E-01` | `Elevation of Privilege` | Chamadas privilegiadas em `ArkheValidityBridge.sol` (`setVerifier`), bypass de `ActionGate.sol` / `AegisPolicyRegistry.sol`, contenção cross-domain ou mutação/desescalada sem quórum 2-de-3 pós-bootstrap em `SafetyPlane.sol` / `arkhe-safety-gateway` / `agievm-client` e tentativa de `unjail` indevido no supervisor `x/clock` | `governance` imutável em `ArkheValidityBridge.sol`, portão fail-closed `ActionGate.sol` (`REJECTED_INDETERMINATE`), política `AegisPolicyRegistry.sol`, matriz de domínios Guardian L7 (`ContainmentDomain`, `onlyDomainGuardianOrWarden`, `canPerformContainment`), quórum 2-de-3 do `Warden Triumvirate` pós-bootstrap (`configureWardenTriumvirate`, `approveRecoveryAction`) com `EnvelopeRecoveryProof` assinado (`verifyRecoveryProof`, `SafetyPlaneClient`, `arkhe-safety-gateway/src/relayer.rs`) e recuperação restrita a `Sudo(unjail)` pré-verificado | `kernel/arkhe-chain/tests/validity_bridge.rs`, `contracts/agievm/test/ActionGate.t.sol`, `contracts/agievm/test/AegisSafetyPlane.t.sol` (`test_guardian_domain_matrix_rejects_cross_domain_containment`, `test_admin_mutations_require_triumvirate_quorum_after_bootstrap`, `testDeescalationRevertsWithoutSignedEnvelopeRecoveryProof`), `contracts/cosmwasm/xclock-heartbeat-supervisor/tests/vm_gas_and_unjail.rs` | Segurança de Smart Contracts / Governança |

## 3. Contrato Estruturado (Auditado em CI)

```json stride-threat-model
{
  "schema_version": "1.0",
  "surface": "P2P (L1-L4), Consenso On-Chain, Bridges EVM/CosmWasm e Signatários/Relayers",
  "assets": [
    "Chaves Ed25519 de validador/remetente, chaves ML-DSA-65 (arkhe-afir) e endereço governance imutável da bridge EVM",
    "Estado canônico da cadeia, snapshots persistidos e trilhas de replay/auditoria (kernel/arkhe-chain)",
    "Chunks de tensores/artefatos endereçados por conteúdo BLAKE3/CIDv1 (arkhe-omninode-client)",
    "Recibos de inferência e entrega AFIR (arkhe-afir) e quórum BFT de governança (arkhe-openclaw)",
    "Integridade de liquidação, hierarquia L7 Guardian com quórum 2-de-3 pós-bootstrap (SafetyPlane/Warden Triumvirate) e resiliência RPC fail-closed (ArkheValidityBridge.sol, contracts/agievm, xclock-heartbeat-supervisor, arkhe-safety-gateway, agievm-client e arkhe-juno-relayer)",
    "Monotonicidade de checkpoints e testemunha anti-rollback fail-closed do CRM Bridge (integration/arkhe-crm-bridge/src/witness.rs::FileCheckpointWitness)"
  ],
  "trust_boundaries": [
    "Peers P2P não confiáveis -> p2p/crates/l1-distribution/arkhe-omninode-client (fetch e verificação CIDv1/BLAKE3)",
    "Provedores de inferência -> p2p/crates/l2-provenance/arkhe-afir (recibos ML-DSA-65 e blindagem de salt)",
    "Validadores potencialmente bizantinos -> p2p/crates/l4-governance/arkhe-openclaw e kernel/arkhe-chain (quórum BFT > 2/3)",
    "Relayers e clientes off-chain (orchestration/arkhe-safety-gateway, quadratic-agi/packages/arkhe-juno-relayer e quadratic-agi/packages/agievm-client) -> contratos EVM/CosmWasm (ArkheValidityBridge, ActionGate, SafetyPlane L7 Guardian 2-de-3, xclock-heartbeat-supervisor)",
    "Operador / ambiente de execução / SQLite local -> material de assinatura em memória vs requisito de custódia KMS/HSM e testemunha anti-rollback fail-closed (FileCheckpointWitness)"
  ],
  "external_refs": [
    "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/relayer.py",
    "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/crypto.py",
    "quadratic-agi/packages/arkhe-juno-relayer/tests/test_relayer_crash_reconciliation.py",
    "quadratic-agi/packages/arkhe-juno-relayer/tests/test_crypto_and_mmr.py",
    "quadratic-agi/packages/arkhe-juno-relayer/tests/test_relayer_transports.py::test_juno_relayer_failover_rotates_fallback_nodes_and_enforces_10s_default_timeout",
    "quadratic-agi/packages/agievm-client/src/agievm_client/client.py::RpcResiliencePolicy",
    "quadratic-agi/packages/agievm-client/src/agievm_client/client.py::_is_transient_rpc_error",
    "quadratic-agi/packages/agievm-client/src/agievm_client/client.py::SafetyPlaneClient",
    "quadratic-agi/packages/agievm-client/src/agievm_client/client.py::EnvelopeRecoveryProof",
    "quadratic-agi/packages/agievm-client/tests/test_rpc_resilience.py::test_failover_recovers_on_transient_503_and_does_not_retry_rejected_reason"
  ],
  "threats": [
    {
      "id": "P2P-S-01",
      "stride_category": "Spoofing",
      "entry_point": "Submissão de assinaturas forjadas/maleáveis em contracts/agievm, replay de handshake binário P2P v2 em hyperspace-node, signatário não autorizado em contingência SLH-DSA L4, recibos AFIR (arkhe-afir) e votos/transações em kernel/arkhe-chain",
      "mitigation_ref": [
        "contracts/agievm/src/ECDSAVerifier.sol",
        "p2p/crates/l2-provenance/arkhe-afir/src/verifier.rs",
        "p2p/services/hyperspace-node/src/handshake.rs::HandshakeNonceCache",
        "p2p/crates/l4-governance/arkhe-governance-journal/src/lib.rs::SlhDsaContingencyTrustPolicy",
        "kernel/arkhe-chain/src/tx.rs"
      ],
      "verification_test": [
        "contracts/agievm/test/EIP1271Verifier.t.sol",
        "p2p/crates/l2-provenance/arkhe-afir/tests/afir_retrieval.rs",
        "p2p/services/hyperspace-node/src/handshake.rs::test_handshake_nonce_cache_rejects_replay_and_prunes_after_expiry",
        "p2p/services/hyperspace-node/src/handshake.rs::test_handshake_nonce_cache_fails_closed_at_capacity_until_expiry",
        "p2p/services/l4-governance-gateway/tests/gateway_integration.rs",
        "kernel/arkhe-chain/tests/c2_canonical_vote.rs"
      ],
      "residual_risk": "O nó kernel/arkhe-chain ainda mantém a chave Ed25519 do proponente em memória de processo; custódia não exportável em HSM/KMS FIPS 140-3 permanece requisito operacional de produção.",
      "owner_role": "Engenharia de Protocolo"
    },
    {
      "id": "P2P-T-01",
      "stride_category": "Tampering",
      "entry_point": "Entrega de chunks adulterados via rede P2P (arkhe-omninode-client), equivocação BFT (arkhe-openclaw / kernel/arkhe-chain), adulteração de payload em contingência SLH-DSA L4, prova inválida em ArkheValidityBridge.sol e rollback ou fork de checkpoints SQLite no CRM Bridge (integration/arkhe-crm-bridge)",
      "mitigation_ref": [
        "p2p/crates/l1-distribution/arkhe-omninode-client/src/cid.rs",
        "p2p/crates/l4-governance/arkhe-openclaw/src/bft.rs",
        "p2p/crates/l4-governance/arkhe-governance-journal/src/lib.rs::SlhDsaContingencyCanonicalPayload",
        "contracts/ArkheValidityBridge.sol",
        "integration/arkhe-crm-bridge/src/witness.rs::FileCheckpointWitness"
      ],
      "verification_test": [
        "p2p/crates/l1-distribution/arkhe-omninode-client/tests/libp2p_fetch.rs",
        "p2p/crates/l4-governance/arkhe-openclaw/tests/golden_vectors.rs",
        "p2p/services/l4-governance-gateway/tests/gateway_integration.rs",
        "kernel/arkhe-chain/tests/c1_reorg.rs",
        "kernel/arkhe-chain/tests/validity_bridge.rs",
        "integration/arkhe-crm-bridge/tests/protocol_v2.rs"
      ],
      "residual_risk": "Verificação de integridade rejeita bytes corrompidos, mas não prova disponibilidade futura nem resistência a ataques Sybil/eclipse sem diversidade real de operadores e peers.",
      "owner_role": "Engenharia P2P / Smart Contracts"
    },
    {
      "id": "P2P-R-01",
      "stride_category": "Repudiation",
      "entry_point": "Contestação de recibos AFIR emitidos (arkhe-afir), envelopes de contingência SLH-DSA L4 (arkhe-governance-journal / l4-governance-gateway), histórico de blocos (kernel/arkhe-chain) e envios cross-chain do relayer (quadratic-agi/packages/arkhe-juno-relayer)",
      "mitigation_ref": [
        "p2p/crates/l2-provenance/arkhe-afir/src/signer.rs",
        "p2p/crates/l4-governance/arkhe-governance-journal/src/lib.rs::verify_and_record_slh_dsa_contingency_atomic",
        "p2p/services/l4-governance-gateway/src/service.rs::with_slh_dsa_trust_policy",
        "kernel/arkhe-chain/src/audit_bundle.rs",
        "kernel/arkhe-chain/src/replay_log.rs"
      ],
      "verification_test": [
        "p2p/crates/l2-provenance/arkhe-afir/tests/invariant_receipt_proofs.rs",
        "p2p/crates/l4-governance/arkhe-governance-journal/src/lib.rs::test_slh_dsa_contingency_journal_blocks_replay_across_restarts",
        "p2p/services/l4-governance-gateway/tests/gateway_integration.rs",
        "kernel/arkhe-chain/tests/audit_bundle.rs",
        "kernel/arkhe-chain/tests/replay_log.rs"
      ],
      "residual_risk": "Reconciliação após falha do relayer depende da persistência íntegra do ledger local e da ancoragem verificada em cadeia externa.",
      "owner_role": "Engenharia de Protocolo"
    },
    {
      "id": "P2P-I-01",
      "stride_category": "Information Disclosure",
      "entry_point": "Vazamento de credenciais em URLs/query strings e payloads sensíveis nos recibos AFIR (arkhe-afir::afir_retrieval)",
      "mitigation_ref": [
        "p2p/crates/l2-provenance/arkhe-afir/src/afir_retrieval.rs"
      ],
      "verification_test": [
        "p2p/crates/l2-provenance/arkhe-afir/tests/afir_retrieval.rs"
      ],
      "residual_risk": "Blindagem por salt protege os hashes do recibo contra correlação trivial, mas metadados de transporte (IP/timing) e credenciais fora da lista de chaves conhecidas exigem higiene no cliente.",
      "owner_role": "Segurança de Criptografia"
    },
    {
      "id": "P2P-D-01",
      "stride_category": "Denial of Service",
      "entry_point": "Inundação do mempool (kernel/arkhe-chain), indisponibilidade ou lentidão de endpoints RPC/verificador ZK (agievm-client / arkhe-juno-relayer) e ausência de heartbeat ou estouro de gás em xclock-heartbeat-supervisor",
      "mitigation_ref": [
        "kernel/arkhe-chain/src/halt.rs",
        "kernel/arkhe-chain/src/contingency.rs",
        "contracts/cosmwasm/xclock-heartbeat-supervisor/src/contract.rs"
      ],
      "verification_test": [
        "kernel/arkhe-chain/tests/limits.rs",
        "kernel/arkhe-chain/tests/halt.rs",
        "kernel/arkhe-chain/tests/contingency.rs",
        "contracts/cosmwasm/xclock-heartbeat-supervisor/tests/ttl_jail_envelope.rs",
        "contracts/cosmwasm/xclock-heartbeat-supervisor/tests/vm_gas_and_unjail.rs"
      ],
      "residual_risk": "Parada fail-closed, failover multi-endpoint com SLA de timeout (5s AGIEVM / 10s Juno, zero retries em REJECTED_*/SAFETY_VETO/WARDEN_HOLD/G_FAIL) e jail por TTL preservam segurança em detrimento de vivacidade; recuperação operacional exige intervenção coordenada e redundância de validadores/relayers.",
      "owner_role": "Engenharia de Protocolo / SRE"
    },
    {
      "id": "P2P-E-01",
      "stride_category": "Elevation of Privilege",
      "entry_point": "Tentativa de troca não autorizada de verificador em ArkheValidityBridge.sol, bypass de ActionGate.sol / AegisPolicyRegistry.sol, contenção cross-domain ou mutação administrativa/desescalada sem quórum 2-de-3 pós-bootstrap e EnvelopeRecoveryProof em SafetyPlane.sol / arkhe-safety-gateway, ou unjail não autorizado em xclock-heartbeat-supervisor",
      "mitigation_ref": [
        "contracts/ArkheValidityBridge.sol",
        "contracts/agievm/src/ActionGate.sol",
        "contracts/agievm/src/AegisPolicyRegistry.sol",
        "contracts/agievm/src/IGuardianHierarchy.sol::ContainmentDomain",
        "contracts/agievm/src/SafetyPlane.sol::onlyDomainGuardianOrWarden",
        "contracts/agievm/src/SafetyPlane.sol::canPerformContainment",
        "contracts/agievm/src/SafetyPlane.sol::configureWardenTriumvirate",
        "contracts/agievm/src/SafetyPlane.sol::approveRecoveryAction",
        "contracts/agievm/src/SafetyPlane.sol::verifyRecoveryProof",
        "orchestration/arkhe-safety-gateway/src/relayer.rs",
        "contracts/cosmwasm/xclock-heartbeat-supervisor/src/contract.rs"
      ],
      "verification_test": [
        "kernel/arkhe-chain/tests/validity_bridge.rs",
        "contracts/agievm/test/ActionGate.t.sol",
        "contracts/agievm/test/AegisSafetyPlane.t.sol::test_guardian_domain_matrix_rejects_cross_domain_containment",
        "contracts/agievm/test/AegisSafetyPlane.t.sol::test_admin_mutations_require_triumvirate_quorum_after_bootstrap",
        "contracts/agievm/test/AegisSafetyPlane.t.sol::testDeescalationRevertsWithoutSignedEnvelopeRecoveryProof",
        "contracts/cosmwasm/xclock-heartbeat-supervisor/tests/vm_gas_and_unjail.rs"
      ],
      "residual_risk": "O endereço imutável governance da bridge deve ser um multisig com timelock em produção e o Warden Triumvirate 2-de-3 deve ser configurado imediatamente no bootstrap do SafetyPlane; chaves únicas sem custódia HSM comprometeriam atualizações críticas.",
      "owner_role": "Segurança de Smart Contracts"
    }
  ]
}
```
