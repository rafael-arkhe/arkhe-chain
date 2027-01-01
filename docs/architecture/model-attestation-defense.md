# Defesa de Atestação de Modelo em Runtime (`ModelAttestation`)

## 1. Contexto e Modelo de Ameaça

Em pipelines de inferência protegidos por atestação constitucional e enclaves TEE (`arkhe-attestation-daemon` e `arkhe-tee`), comprovar apenas a identidade do binário do host ou do ambiente de execução não basta para garantir que os pesos efetivamente inferidos correspondem ao modelo auditado. Um ator com acesso privilegiado ao runtime de inferência pode tentar:

1. **Adulteração silenciosa do modelo base**: substituir pesos quantizados ou checkpoints em disco/memória por variantes não auditadas ou comprometidas (`base_model_sha256` divergente).
2. **Injeção de adaptadores não autorizados**: carregar adaptadores LoRA/PEFT não assinados, com assinatura forjada ou reaproveitados de outro modelo base (`active_adapters`).
3. **Patching em memória em tempo de execução**: desativar proteções contra modificação de páginas de pesos em RAM/VRAM (`memory_patch_guard_enabled == false`) após a medição inicial de carga.

Para neutralizar essas classes de ataque, o `rafael-arkhe/arkhe-chain` estabelece o contrato criptográfico `ModelAttestation` com verificação estritamente **fail-closed** em runtime.

## 2. Contrato Canônico `ModelAttestation`

Definido em `p2p/crates/common/arkhe-tee/src/model_attestation.rs` (habilitado pela feature `model-attestation`) e reexportado por `orchestration/arkhe-attestation-daemon`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedModelAdapter {
    pub adapter_id: String,
    pub adapter_sha256: Digest32,
    #[serde(rename = "signer_pubkey_hex")]
    pub signer_pubkey: Ed25519PublicKey32,
    #[serde(rename = "signature_hex")]
    pub signature: Ed25519Signature64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelAttestation {
    pub base_model_sha256: Digest32,
    #[serde(default)]
    pub active_adapters: Vec<SignedModelAdapter>,
    pub memory_patch_guard_enabled: bool,
}
```

### 2.1 Separação de Domínio e Assinatura Ed25519 Estrita

- **Domínio de assinatura de adaptador**: `MODEL_ADAPTER_SIG_DOMAIN = b"ARKHE-MODEL-ADAPTER-SIG-V1\0"`.
- Cada adaptador ativo é assinado sobre o resumo `SHA-256` canônico com prefixação por comprimento:
  ```text
  SHA-256(
    "ARKHE-MODEL-ADAPTER-SIG-V1\0"
    || len_le64(32) || base_model_sha256
    || len_le64(len(trim(adapter_id))) || trim(adapter_id)
    || len_le64(32) || adapter_sha256
  )
  ```
- O vínculo explícito com `base_model_sha256` impede replay de um adaptador assinado para um modelo `A` sobre um modelo `B`.
- A verificação utiliza `ed25519_dalek::VerifyingKey::verify_strict` e rejeita explicitamente chaves públicas de ordem fraca (`vk.is_weak()`), chaves fora da lista opcional `trusted_adapter_signers`, `adapter_id` vazio ou duplicado e `adapter_sha256 == Digest32::ZERO`.

### 2.2 Opções CLI `--expected-model-digest` e `--trusted-adapter-pubkey`

O binário `arkhe-attestation-daemon` expõe as opções:

```bash
arkhe-attestation-daemon \
  --socket /run/arkhe/attestation.sock \
  --db-path /var/lib/arkhe/attestation.sqlite \
  --key-path /etc/arkhe/attestation.key \
  --expected-model-digest <64_HEX_SHA256> \
  --trusted-adapter-pubkey <64_HEX_ED25519_PUBKEY>
```

Regras de parsing (`parse_expected_model_digest` e validação no boot):
- `--expected-model-digest` aceita 64 caracteres hexadecimais (32 bytes), com prefixo opcional `sha256:` ou `0x`.
- Rejeita em modo fail-closed na inicialização qualquer valor vazio, malformado, com comprimento diferente de 32 bytes ou composto exclusivamente por zeros (`Digest32::ZERO`).
- `--trusted-adapter-pubkey` (repetível) exige `--expected-model-digest` configurado e valida no boot que cada chave pública Ed25519 possui 32 bytes hexadecimais válidos e não é de ordem fraca (`!vk.is_weak()`).
- Quando configurado, `ModelAttestation` passa a ser obrigatório em toda requisição `AttestationRequest`; sua ausência resulta em rejeição imediata.

## 3. Integração no Pipeline de Atestação

### 3.1 `orchestration/arkhe-attestation-daemon`

No serviço `IsolatedAttestationService::attest`:

1. Valida identidade e COI (`validate_identity_and_coi`).
2. Verifica identidade da requisição e diário de replay (`INV-ARKHE-07`).
3. Valida envelope de frescor e revogação OCSP/C2PA (`OcspFreshnessEnvelope`).
4. **Valida `ModelAttestation` (`validate_model_attestation`)** antes de consultar ou mutar o razão formal SQLite e antes de consumir `operation_id` no diário de replay.
5. Caso a política `--expected-model-digest` esteja configurada ou `req.model_attestation` esteja presente, qualquer violação retorna `VerifierError::ModelAttestationRejected` (prefixo `FAIL_CLOSED:`).
6. Na fronteira IPC (`src/ipc.rs`), `VerifierError::ModelAttestationRejected` é mapeado para o código estruturado `AttestationIpcErrorCode::ModelAttestationRejected`, garantindo resposta com `ok = false`, `attestation = None` e `persistence_proof = None`.

### 3.2 `p2p/crates/common/arkhe-tee`

Para ambientes com enclave Intel TDX:

- `ModelAttestation::digest()` produz o resumo `SHA-256` canônico prefixado por comprimento sob o domínio `MODEL_ATTESTATION_DOMAIN = MODEL_ATTESTATION_DOMAIN_V2 = b"ARKHE-MODEL-ATTESTATION-V2"`, hasheando diretamente os bytes brutos de `signer_pubkey` (32 bytes) e `signature` (64 bytes).
- `derive_model_attestation_report_data(&ModelAttestation)` deriva o campo `report_data` de 64 bytes (`ReportData64`) via `derive_report_data_with_domain(MODEL_ATTESTATION_DOMAIN, digest)`.
- `verify_model_attestation_quote(&TdxQuoteMetadata, &ModelAttestation, &ModelAttestationPolicy)` valida a política fail-closed do modelo e comprova igualdade exata com `meta.report_data`, retornando `TeeError::VerificationFailed` ou `TeeError::ReportDataMismatch` em caso de divergência.

## 4. Matriz de Rejeição Fail-Closed

| Condição de Falha | Erro de Contrato (`ModelAttestationError`) | Código IPC (`AttestationIpcErrorCode`) | Consome Replay? |
|---|---|---|---|
| `--expected-model-digest` inválido ou nulo | `InvalidExpectedDigest` | Encerramento fail-closed no boot | Não |
| `--trusted-adapter-pubkey` inválido, fraco ou sem `--expected-model-digest` | Erro fail-closed de boot (`main.rs`) | Encerramento fail-closed no boot | Não |
| `model_attestation` ausente com digest esperado | `MissingAttestation` | `model_attestation_rejected` | Não |
| `base_model_sha256` nulo | `ZeroBaseModelDigest` | `model_attestation_rejected` | Não |
| `base_model_sha256 != expected_model_digest` | `BaseModelDigestMismatch` | `model_attestation_rejected` | Não |
| `memory_patch_guard_enabled == false` | `MemoryPatchGuardDisabled` | `model_attestation_rejected` | Não |
| `active_adapters` sem assinatura (`signature == Ed25519Signature64::ZERO` ou `signature_hex` não canônico no JSON) | `MissingAdapterSignature` / erro de desserialização | `model_attestation_rejected` / `invalid_command` | Não |
| Assinatura Ed25519 forjada ou replay cross-model | `InvalidAdapterSignature` | `model_attestation_rejected` | Não |
| Chave pública Ed25519 inválida ou de ordem fraca | `InvalidAdapterSignerKey` | `model_attestation_rejected` | Não |
| Signatário fora de `trusted_adapter_signers` | `UntrustedAdapterSigner` | `model_attestation_rejected` | Não |
| `adapter_id` vazio ou duplicado | `EmptyAdapterId` / `DuplicateAdapterId` | `model_attestation_rejected` | Não |
| `report_data` do quote TDX diverge da atestação | `TeeError::ReportDataMismatch` | N/A (camada `arkhe-tee`) | N/A |

## 5. Verificação e Evidência

A suíte de testes consumidores que valida esta defesa está distribuída em:

- `orchestration/arkhe-attestation-daemon/tests/model_attestation_fail_closed.rs`:
  - Testes negativos de contrato e parsing de `--expected-model-digest`;
  - Testes end-to-end em `IsolatedAttestationService::attest` (incluindo preservação de `operation_id` no replay journal após rejeição);
  - Testes sobre Unix domain socket IPC (`send_ipc_command`);
  - Execução real do binário `arkhe-attestation-daemon` com `--expected-model-digest` e `--trusted-adapter-pubkey`.
- `p2p/crates/common/arkhe-tee/tests/integration.rs`:
  - Verificação de acoplamento `ModelAttestation` <-> `report_data` em `TdxQuoteMetadata`.
