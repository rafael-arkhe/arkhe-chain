# Migração de Governança L4: Certificados de Escopo do Gateway, Validadores com Garantia e Listas de Confiança Obrigatórias

Este guia descreve as alterações incompatíveis (quebras de contrato) introduzidas para endurecer a camada de governança L4 contra:

1. Rebaixamento de escopo de propostas autoassinadas (*scope downgrade*) via derivação determinística pelo `l4-governance-gateway` e vinculação criptográfica híbrida (`RsiAdmissionCertificate` v2).
2. Lavagem de reputação Sybil (*reputation whitewashing*) em `arkhe-openclaw`, migrando o `AgentReputationTracker` para chaves públicas Ed25519 vinculadas a garantia (*bond*) e período probatório de épocas.
3. Aceitação de pacotes de evidência RSI assinados por chaves arbitrárias, removendo APIs sem lista de permissão (*allowlist*) em `arkhe-ann-spec`, `arkhe-ann-py` e `quadratic-agi`.

---

## 1. Certificados de Admissão com Escopo Derivado pelo Gateway (`RsiAdmissionCertificate` v2)

### O que mudou

- **`arkhe-crypto`**:
  - `ProposalScope` passou a ser o tipo canônico definido em `arkhe_crypto` e reexportado por `arkhe_openclaw`.
  - O separador de domínio de `RsiAdmissionCertificate` foi atualizado para `RSI_ADMISSION_CERT_DOMAIN` v2 (`ARKHE-RSI-ADMISSION-CERT-V2:`), vinculando `certified_scope: ProposalScope` e `manifest_digest: [u8; 32]` à assinatura híbrida (`ML-DSA-65` + `Ed25519`).
  - Foram adicionados `GatewayTrustRoot` e `GatewayTrustPolicy` para fixação (*pinning*) das chaves públicas autorizadas dos gateways e exigência de quórum de certificados de admissão.
- **`l4-governance-gateway`**:
  - `L4GatewayService::ingest_and_certify` agora recebe um `WeightArtifactManifest` canônico e deriva `certified_scope` exclusivamente a partir dos caminhos, tipos de artefato e metadados de destino declarados no manifesto, ignorando qualquer escopo autodeclarado pelo chamador.
  - Caminhos de pesos (`*.safetensors`, `*.gguf`, `weights/**`, `lora/**`) resultam em `ProposalScope::ProtectedWeights`; alterações constitucionais ou de políticas de segurança resultam em `ProposalScope::ProtectedConstitution`.
- **`hyperspace-node-service` e `arkhe-openclaw`**:
  - `SelfImprovementProposal` em `hyperspace-node-service` agora carrega `scope: ProposalScope` vinculado em `compute_id` (`ARKHE-RSI-PROPOSAL-V2:`).
  - `admit_rsi_proposal` e `GovernanceExecutionGate` (`verify_envelope_inner` e `authorize_execution`) operam em modo *fail-closed*: rejeitam propostas sem `GatewayTrustPolicy` configurada, sem quórum válido de `RsiAdmissionCertificate` ou cujo `proposal.scope` divirja do `certified_scope` assinado pelo gateway.

### Passos de migração para operadores

1. **Atualizar os keystores e raízes de confiança do gateway**:
   - Exporte a chave pública híbrida (`ml_dsa_public_key` + `ed25519_public_key`) e o `gateway_id` de cada instância de `l4-governance-gateway`.
   - Construa `GatewayTrustPolicy::new(roots, min_quorum)` com `min_quorum >= 1` e injete essa política em `GovernanceConfig.gateway_policy` (`governance-sidecar`), em `GovernanceExecutionGate` e nos nós `hyperspace-node-service`.
2. **Atualizar clientes de submissão de propostas**:
   - Passe a enviar `WeightArtifactManifest` para o `l4-governance-gateway` e anexar os `RsiAdmissionCertificate` retornados tanto em `SignedGovernanceEnvelope.admission_certificates` quanto em `IpcRequest::SubmitProposal.admission_certificates`.
   - Propostas antigas emitidas com `RsiAdmissionCertificate` v1 ou sem certificados de gateway devem ser recertificadas antes da reexecução.

---

## 2. Reputação de Validadores com Garantia (*Bond*) e Compromisso por Época

### O que mudou

- **`arkhe-openclaw::reputation`**:
  - `AgentReputationTracker` passou a ser indexado diretamente por `ValidatorPubkey` (`[u8; 32]`, chave pública Ed25519 correspondente ao `ValidatorSet`), eliminando o cadastro implícito `get_or_register` nos caminhos de votação BFT.
  - `reputation_bps_or_default` retorna `0` bps (e não mais `10_000` bps) para chaves desconhecidas ou não inscritas.
  - Novos validadores precisam ser inscritos explicitamente via `enroll_validator(pubkey, bonded_stake, enrolled_epoch)` com `bonded_stake >= DEFAULT_MIN_VALIDATOR_BOND` e aguardar `DEFAULT_PROBATION_EPOCHS` épocas antes que `effective_reputation_bps` passe a ser elegível para votação.
  - `Deserialize` para `AgentReputation` recalcula `reputation_bps` deterministicamente a partir de `successful_inferences`, `disputed_inferences` e `equivocation_slashes`, bloqueando adulteração de pontuação em snapshots serializados.
  - `ReputationSnapshot` registra um resumo criptográfico BLAKE3 sobre CBOR canônico do estado de reputação por época.

### Passos de migração para operadores

1. **Migrar épocas ativas de `ValidatorSet` para o rastreador com garantia**:
   - Na inicialização da época, itere sobre cada par `(voter_id, pubkey_bytes)` do `ValidatorSet` confirmado em consenso.
   - Chame `tracker.enroll_validator(pubkey_bytes, bonded_stake, enrolled_epoch)` utilizando o saldo real em garantia (*stake*) e a época de inscrição histórica do validador (para validadores já ativos antes da migração, utilize `enrolled_epoch = current_epoch.saturating_sub(DEFAULT_PROBATION_EPOCHS)` e restaure seus contadores verificados).
2. **Persistir e auditar snapshots por época**:
   - Gere `tracker.snapshot(epoch)` ao fechar cada época e valide `snapshot.verify_digest()` ao recarregar o estado em reinicializações ou auditorias offline.

---

## 3. Verificadores RSI com Lista de Confiança (*Allowlist*) Obrigatória

### O que mudou

- **`arkhe-ann-spec` e `arkhe-ann-py`**:
  - As funções sem lista de permissão (`verify_rsi_evidence_bundle` e `verify_rsi_evidence_bundle_with_bounds`) foram removidas.
  - Toda verificação de evidência RSI agora exige uma política explícita com `trusted_pubkeys` não vazio (`RsiVerificationPolicy` em Rust; `verify_rsi_evidence_bundle_with_policy` ou `verify_rsi_evidence_bundle_json(..., trusted_pubkeys=...)` em Python).
- **`quadratic-agi`**:
  - `quadratic_agi.governance.verify_rsi_evidence` agora exige `trusted_pubkeys` explícitas (via argumento ou variável de ambiente `ARKHE_TRUSTED_NOSTR_PUBKEYS`, separada por vírgulas, em formato hexadecimal de 64 caracteres minúsculos) e falha em modo *fail-closed* quando ausente, vazia ou malformada.
  - `CognitionBridgeConfig` passou a suportar `trusted_nostr_pubkeys` (carregado automaticamente de `ARKHE_TRUSTED_NOSTR_PUBKEYS` em `CognitionBridgeConfig.from_env`).

### Passos de migração para operadores

1. **Configurar `ARKHE_TRUSTED_NOSTR_PUBKEYS` em todos os ambientes de execução**:
   ```bash
   export ARKHE_TRUSTED_NOSTR_PUBKEYS="<chave_hex_64_chars_1>,<chave_hex_64_chars_2>"
   ```
2. **Atualizar integrações diretas com `arkhe_ann_py` e `quadratic_agi`**:
   - Substitua chamadas antigas a `arkhe_ann_py.verify_rsi_evidence_bundle(bundle_json)` por `arkhe_ann_py.verify_rsi_evidence_bundle_with_policy(bundle_json, trusted_pubkeys, bounds)`.
   - Em `quadratic-agi`, passe `trusted_pubkeys` explicitamente para `verify_rsi_evidence(...)` ou configure `CognitionBridgeConfig(trusted_nostr_pubkeys=(...))` / `ARKHE_TRUSTED_NOSTR_PUBKEYS`.
