# Defesa `ModelAttestation` Fail-Closed contra *Runtime Weight Patching* / *Abliteration*

## 1. Problema e Modelo de Ameaça

Em pipelines de inferência de modelos de linguagem e modelos cognitivos, um atacante com acesso ao espaço de memória do processo de inferência — ou capaz de injetar artefatos pós-carga — pode executar ataques de ***runtime weight patching*** ou ***abliteration*** em memória:

1. **Troca ou adulteração dos pesos do modelo base pós-carga**, mantendo o mesmo rótulo lógico do modelo enquanto o digest real dos pesos em execução diverge do artefato auditado.
2. **Injeção de adaptadores não assinados (LoRA / PEFT / deltas em memória)** que removem recusas de segurança ou alteram o alinhamento sem aprovação criptográfica.
3. **Desativação do guarda de integridade de memória (`memory_patch_guard_enabled == false`)**, permitindo mutação silenciosa de tensores entre o carregamento inicial e a emissão do recibo de atestação.

Sem uma verificação **fail-closed** vinculada ao pipeline de atestação (`orchestration/arkhe-attestation-daemon`), uma inferência comprometida poderia receber um recibo constitucional Ed25519 válido.

---

## 2. Contrato `ModelAttestation`

O contrato canônico é definido em `orchestration/arkhe-attestation-daemon/src/verifier.rs` e reexportado na raiz da biblioteca `arkhe_attestation_daemon`:

- **`ModelAttestation`** (`#[serde(deny_unknown_fields)]`):
  - `base_model_sha256: String` — digest SHA-256 hexadecimal (32 bytes / 64 caracteres hex, não nulo) dos pesos do modelo base efetivamente carregado.
  - `active_adapters: Vec<SignedModelAdapter>` — lista de adaptadores ativos em memória.
  - `memory_patch_guard_enabled: bool` — indica se a proteção contra *patching* de pesos em memória está ativa (`true` obrigatório).
- **`SignedModelAdapter`** (`#[serde(deny_unknown_fields)]`):
  - `adapter_id: String` — identificador lógico não vazio do adaptador.
  - `adapter_sha256: String` — digest SHA-256 hexadecimal (32 bytes, não nulo) dos pesos do adaptador.
  - `signer_pubkey_hex: String` — chave pública Ed25519 (32 bytes hex, validada contra pontos fracos via `VerifyingKey::is_weak()`).
  - `signature_hex: String` — assinatura Ed25519 (64 bytes hex) verificada com `verify_strict` sobre o resumo canônico `BLAKE3(MODEL_ADAPTER_SIGNATURE_DOMAIN, base_model_sha256 || len(adapter_id) || adapter_id || adapter_sha256 || signer_pubkey)`.
- **`ModelAttestationPolicy`**:
  - `expected_model_digest: [u8; 32]` — digest SHA-256 esperado dos pesos do modelo base.
  - `trusted_adapter_keys: Vec<VerifyingKey>` — conjunto de chaves públicas Ed25519 confiáveis autorizadas a assinar `active_adapters`.

### Separação de Domínio e Prevenção de *Replay Cross-Model*

O domínio canônico de assinatura é `AKG:ATTESTATION:MODEL-ADAPTER:v1\0`. Como `base_model_sha256` faz parte da pré-imagem assinada de cada `SignedModelAdapter`, um adaptador legitimamente assinado para um modelo `A` não pode ser reaproveitado sobre um modelo `B`.

---

## 3. Configuração na Fronteira CLI e IPC

O binário `arkhe-attestation-daemon` (`orchestration/arkhe-attestation-daemon/src/main.rs`) expõe as opções:

- `--expected-model-digest <SHA256_HEX>`: fixa o digest SHA-256 esperado do modelo base. Um valor malformado, com comprimento diferente de 32 bytes ou nulo (`00..00`) interrompe a inicialização do daemon em modo **fail-closed**.
- `--trusted-adapter-pubkey <ED25519_HEX>` (repetível): registra chaves públicas Ed25519 confiáveis para assinatura de `active_adapters`. Informar `--trusted-adapter-pubkey` sem `--expected-model-digest` também falha fechado na inicialização.

Na fronteira IPC (`orchestration/arkhe-attestation-daemon/src/ipc.rs`), qualquer rejeição de `ModelAttestation` retorna:

- `ok: false`
- `attestation: None`
- `persistence_proof: None`
- `error_code: Some(AttestationIpcErrorCode::ModelAttestationRejected)`
- `error: Some("FAIL_CLOSED: ...")`

---

## 4. Garantias Fail-Closed

A verificação ocorre em `IsolatedAttestationService::attest` **antes** da leitura do estado formal e **antes** de qualquer escrita no razão SQLite ou no diário de *replay* (`INV-ARKHE-07`):

1. **Política não configurada:** se `--expected-model-digest` / `ModelAttestationPolicy` não foi configurado no verificador, toda requisição `Attest` é rejeitada (`ModelAttestationRejected`) — não existe caminho silencioso *fail-open*.
2. **Atestação ausente:** `AttestationRequest.model_attestation == None` é rejeitada.
3. **Guarda de memória desabilitado:** `memory_patch_guard_enabled == false` é rejeitada.
4. **Divergência de digest do modelo base:** `base_model_sha256` ausente, malformado, nulo ou diferente de `expected_model_digest` é rejeitada.
5. **Adaptador não assinado ou chave não confiável:** qualquer item em `active_adapters` sem `signer_pubkey_hex` presente em `trusted_adapter_keys`, com chave fraca, assinatura Ed25519 inválida (`verify_strict`), ou assinatura vinculada a outro `base_model_sha256` é rejeitada.
6. **Não poluição do diário de *replay*:** rejeições de `ModelAttestation` abortam antes do `commit_attestation_atomically`, preservando a integridade do diário `INV-ARKHE-07`.

---

## 5. Cobertura por Testes Consumidores

Os invariantes acima são validados continuamente pela suíte de integração `orchestration/arkhe-attestation-daemon/tests/model_attestation_fail_closed.rs`:

- `attest_rejects_missing_divergent_unsigned_adapter_and_disabled_guard_fail_closed`
- `ipc_and_cli_consumer_enforces_expected_model_digest_and_model_attestation_fail_closed`

---

## 6. Limitações Conhecidas

- **Fronteira de confiança do host:** a verificação de `ModelAttestation` no daemon garante integridade do contrato recebido, correspondência exata com `--expected-model-digest` e autenticidade criptográfica Ed25519 dos adaptadores declarados. Contudo, fora de um ambiente de execução confiável (TEE/TDX/SEV-SNP com medição de páginas somente leitura e extensão de RTMR), um processo host totalmente comprometido ainda poderia forjar os campos declarados antes do envio ao daemon.
- **Integração futura com medição TEE:** para elevar a garantia de *self-report* estruturado para prova enraizada em hardware, `base_model_sha256` e o estado do guarda de memória devem ser vinculados ao `report_data` de quotes TDX/SGX em `p2p/crates/common/arkhe-tee` e ancorados no recibo AFiR/WormGraph.
