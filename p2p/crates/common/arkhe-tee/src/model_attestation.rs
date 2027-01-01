//! Contrato de atestação de modelo em runtime (`ModelAttestation`) com verificação
//! criptográfica Ed25519 de adaptadores ativos e guarda fail-closed contra patches
//! em memória.
//!
//! Este módulo define a interface canônica usada por `arkhe-tee` e
//! `arkhe-attestation-daemon` para comprovar que:
//!
//! 1. O resumo `SHA-256` do modelo base em execução (`base_model_sha256`) coincide
//!    exatamente com o resumo esperado (`--expected-model-digest`);
//! 2. Todos os adaptadores carregados (`active_adapters`, ex.: LoRA/PEFT) carregam
//!    assinaturas Ed25519 estritas (`verify_strict`) vinculadas ao modelo base e ao
//!    resumo do adaptador;
//! 3. A proteção contra patches arbitrários em memória (`memory_patch_guard_enabled`)
//!    está explicitamente ativa (`true`).

use std::collections::HashSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::report_data::derive_report_data_with_domain;
use crate::types::{Digest32, ReportData64};
#[cfg(feature = "tdx")]
use crate::{error::TeeError, error::TeeResult, quote_meta::TdxQuoteMetadata};

/// Prefixo de separação de domínio para o resumo canônico de [`ModelAttestation`].
pub const MODEL_ATTESTATION_DOMAIN: &[u8] = b"ARKHE-MODEL-ATTESTATION-V1";

/// Prefixo de separação de domínio para a assinatura Ed25519 de cada [`SignedModelAdapter`].
pub const MODEL_ADAPTER_SIG_DOMAIN: &[u8] = b"ARKHE-MODEL-ADAPTER-SIG-V1\0";

/// Erros determinísticos fail-closed da verificação de [`ModelAttestation`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ModelAttestationError {
    /// O parâmetro `--expected-model-digest` fornecido é inválido ou nulo.
    #[error("FAIL_CLOSED: --expected-model-digest inválido: {0}")]
    InvalidExpectedDigest(String),

    /// A política exige atestação de modelo, mas o payload chegou ausente.
    #[error("FAIL_CLOSED: ModelAttestation obrigatório ausente na requisição de atestação")]
    MissingAttestation,

    /// O resumo `base_model_sha256` é composto apenas por zeros.
    #[error("FAIL_CLOSED: base_model_sha256 nulo (Digest32::ZERO) rejeitado")]
    ZeroBaseModelDigest,

    /// O resumo `base_model_sha256` diverge do digest esperado pela política/CLI.
    #[error(
        "FAIL_CLOSED: divergência em base_model_sha256 (esperado={expected}, observado={actual})"
    )]
    BaseModelDigestMismatch {
        /// Resumo SHA-256 esperado (`--expected-model-digest`).
        expected: String,
        /// Resumo SHA-256 reportado na atestação do runtime.
        actual: String,
    },

    /// A guarda contra patches em memória está desabilitada.
    #[error("FAIL_CLOSED: memory_patch_guard_enabled == false rejeitado")]
    MemoryPatchGuardDisabled,

    /// Um adaptador listado em `active_adapters` possui identificador vazio.
    #[error("FAIL_CLOSED: adapter_id vazio em active_adapters")]
    EmptyAdapterId,

    /// Dois adaptadores em `active_adapters` compartilham o mesmo `adapter_id`.
    #[error("FAIL_CLOSED: adapter_id duplicado em active_adapters: '{adapter_id}'")]
    DuplicateAdapterId {
        /// Identificador duplicado detectado.
        adapter_id: String,
    },

    /// Um adaptador listado em `active_adapters` possui resumo SHA-256 nulo.
    #[error("FAIL_CLOSED: adapter_sha256 nulo para adaptador '{adapter_id}'")]
    ZeroAdapterDigest {
        /// Identificador do adaptador com resumo inválido.
        adapter_id: String,
    },

    /// Um adaptador ativo não possui assinatura Ed25519.
    #[error("FAIL_CLOSED: adaptador '{adapter_id}' sem assinatura Ed25519")]
    MissingAdapterSignature {
        /// Identificador do adaptador não assinado.
        adapter_id: String,
    },

    /// A chave pública Ed25519 do signatário do adaptador é inválida ou de ordem fraca.
    #[error("FAIL_CLOSED: chave pública Ed25519 inválida para adaptador '{adapter_id}': {reason}")]
    InvalidAdapterSignerKey {
        /// Identificador do adaptador.
        adapter_id: String,
        /// Motivo da rejeição da chave pública.
        reason: String,
    },

    /// A chave pública Ed25519 do adaptador não pertence ao conjunto de signatários confiáveis.
    #[error(
        "FAIL_CLOSED: signatário Ed25519 não confiável para adaptador '{adapter_id}' (chave={signer_pubkey_hex})"
    )]
    UntrustedAdapterSigner {
        /// Identificador do adaptador.
        adapter_id: String,
        /// Chave pública em hexadecimal reportada pelo adaptador.
        signer_pubkey_hex: String,
    },

    /// A assinatura Ed25519 do adaptador é malformada ou falha na verificação estrita.
    #[error("FAIL_CLOSED: assinatura Ed25519 inválida para adaptador '{adapter_id}': {reason}")]
    InvalidAdapterSignature {
        /// Identificador do adaptador.
        adapter_id: String,
        /// Motivo técnico da rejeição da assinatura.
        reason: String,
    },

    /// Estado epistêmico `FORMALLY_VERIFIED` ou `PRODUCTION_CONTAINED` declarado sem prova formal.
    #[error(
        "FAIL_CLOSED: estado epistêmico FORMALLY_VERIFIED/PRODUCTION_CONTAINED exige formal_proof verificado (Seam S4 / AACA-I9)"
    )]
    MissingFormalProofForFormallyVerified,

    /// O `artifact_hash` da prova formal diverge do `base_model_sha256` atestado.
    #[error(
        "FAIL_CLOSED: artifact_hash da prova formal diverge de base_model_sha256 (esperado={expected}, observado={actual})"
    )]
    FormalProofArtifactHashMismatch {
        /// Resumo SHA-256 do modelo base atestado.
        expected: String,
        /// Resumo do artefato vinculado à prova formal.
        actual: String,
    },

    /// A prova formal declarada contém `sorry` e não pode sustentar verificação formal.
    #[error("FAIL_CLOSED: prova formal '{property_id}' contaminada por sorry (Seam S2 / AACA-I9)")]
    TaintedFormalProofSorry {
        /// Identificador da propriedade formal contaminada.
        property_id: String,
    },

    /// A prova formal declarada possui `property_id` vazio.
    #[error("FAIL_CLOSED: property_id vazio na prova formal AACA (Seam S2)")]
    EmptyFormalProofPropertyId,

    /// Um resumo obrigatório da prova formal (`assumptions_digest` ou `proof_digest`) é nulo.
    #[error("FAIL_CLOSED: resumo nulo (Digest32::ZERO) em formal_proof.{field}")]
    ZeroFormalProofDigest {
        /// Nome do campo cujo resumo é nulo.
        field: &'static str,
    },
}

/// Estado epistêmico derivado exclusivamente de artefatos verificados (Seam S4 / `AACA-I9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AacaEpistemicState {
    /// Hipótese sem validação empírica completa.
    Hypothesis,
    /// Validado empiricamente contra suíte de testes.
    EmpiricallyTested,
    /// Calibrado com ECE e cobertura conformal sob shift.
    CalibratedUnderShift,
    /// Formalmente verificado por prova sem `sorry` vinculada ao artefato.
    FormallyVerified,
    /// Contido em produção com prova formal e contenção verificada.
    ProductionContained,
}

impl AacaEpistemicState {
    /// Retorna `true` quando o estado epistêmico exige prova formal verificada (Seam S2/S4).
    #[must_use]
    pub const fn requires_formal_proof(self) -> bool {
        matches!(self, Self::FormallyVerified | Self::ProductionContained)
    }
}

/// Referência canônica de prova formal verificada (Seam S2) ancorada na atestação de modelo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AacaFormalProofRef {
    /// Identificador lógico não vazio da propriedade formal verificada.
    pub property_id: String,
    /// Resumo canônico (32 bytes) das hipóteses/assumptions da prova formal.
    pub assumptions_digest: Digest32,
    /// Resumo (32 bytes) do artefato verificado (deve coincidir com `base_model_sha256`).
    pub artifact_hash: Digest32,
    /// Resumo canônico (32 bytes) do artefato de prova formal verificado.
    pub proof_digest: Digest32,
    /// Indica se a prova contém `sorry` (qualquer valor `true` falha fechado).
    pub contains_sorry: bool,
}

/// Vínculo AACA (Seam S2 + Seam S4 / `AACA-I9`) ancorado no digest e quote TEE de [`ModelAttestation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AacaModelBinding {
    /// Estado epistêmico derivado dos artefatos de verificação.
    pub epistemic_state: AacaEpistemicState,
    /// Prova formal verificada (obrigatória para `FORMALLY_VERIFIED` e `PRODUCTION_CONTAINED`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_proof: Option<AacaFormalProofRef>,
}

/// Adaptador ativo (ex.: LoRA/PEFT) carregado sobre o modelo base, com assinatura Ed25519.
///
/// Invariante canônica de codificação hexadecimal:
/// - `signer_pubkey_hex` deve conter exatamente 64 caracteres `[0-9a-f]` minúsculos, sem espaços;
/// - `signature_hex` deve conter exatamente 128 caracteres `[0-9a-f]` minúsculos, sem espaços.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedModelAdapter {
    /// Identificador lógico não vazio do adaptador ativo.
    pub adapter_id: String,
    /// Resumo SHA-256 (32 bytes) dos pesos imutáveis do adaptador.
    pub adapter_sha256: Digest32,
    /// Chave pública Ed25519 (32 bytes) em hexadecimal canônico minúsculo estrito
    /// (`[0-9a-f]`, exatamente 64 caracteres, sem whitespace).
    pub signer_pubkey_hex: String,
    /// Assinatura Ed25519 (64 bytes) em hexadecimal canônico minúsculo estrito
    /// (`[0-9a-f]`, exatamente 128 caracteres, sem whitespace) sobre [`Self::signing_digest`].
    pub signature_hex: String,
}

impl SignedModelAdapter {
    /// Calcula o resumo canônico SHA-256 com separação de domínio assinado pelo signatário
    /// Ed25519, vinculando `base_model_sha256`, `adapter_id` e `adapter_sha256`.
    #[must_use]
    pub fn signing_digest(
        base_model_sha256: Digest32,
        adapter_id: &str,
        adapter_sha256: Digest32,
    ) -> Digest32 {
        let mut hasher = Sha256::new();
        hasher.update(MODEL_ADAPTER_SIG_DOMAIN);
        update_len_prefixed(&mut hasher, base_model_sha256.as_bytes());
        update_len_prefixed(&mut hasher, adapter_id.trim().as_bytes());
        update_len_prefixed(&mut hasher, adapter_sha256.as_bytes());
        let out: [u8; 32] = hasher.finalize().into();
        Digest32::from(out)
    }

    /// Constrói e assina um [`SignedModelAdapter`] vinculado a `base_model_sha256`.
    pub fn sign(
        base_model_sha256: Digest32,
        adapter_id: impl Into<String>,
        adapter_sha256: Digest32,
        signing_key: &SigningKey,
    ) -> Result<Self, ModelAttestationError> {
        let adapter_id = adapter_id.into();
        if adapter_id.trim().is_empty() {
            return Err(ModelAttestationError::EmptyAdapterId);
        }
        if base_model_sha256.is_zero() {
            return Err(ModelAttestationError::ZeroBaseModelDigest);
        }
        if adapter_sha256.is_zero() {
            return Err(ModelAttestationError::ZeroAdapterDigest { adapter_id });
        }
        let digest = Self::signing_digest(base_model_sha256, &adapter_id, adapter_sha256);
        let signature = signing_key.sign(digest.as_bytes());
        Ok(Self {
            adapter_id,
            adapter_sha256,
            signer_pubkey_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }

    /// Verifica em modo estritamente fail-closed a integridade do adaptador, a codificação
    /// hexadecimal canônica minúscula estrita (`[0-9a-f]`, sem whitespace, 64 chars para
    /// `signer_pubkey_hex` e 128 chars para `signature_hex`), a chave pública Ed25519
    /// (rejeitando pontos de ordem fraca) e a assinatura via `verify_strict`.
    pub fn verify_signature(
        &self,
        base_model_sha256: Digest32,
        trusted_signers: &[[u8; 32]],
    ) -> Result<(), ModelAttestationError> {
        let trimmed_id = self.adapter_id.trim();
        if trimmed_id.is_empty() {
            return Err(ModelAttestationError::EmptyAdapterId);
        }
        if self.adapter_sha256.is_zero() {
            return Err(ModelAttestationError::ZeroAdapterDigest {
                adapter_id: self.adapter_id.clone(),
            });
        }
        if self.signature_hex.is_empty() {
            return Err(ModelAttestationError::MissingAdapterSignature {
                adapter_id: self.adapter_id.clone(),
            });
        }

        let vk = decode_verifying_key(&self.signer_pubkey_hex, &self.adapter_id)?;
        if !trusted_signers.is_empty() && !trusted_signers.contains(&vk.to_bytes()) {
            return Err(ModelAttestationError::UntrustedAdapterSigner {
                adapter_id: self.adapter_id.clone(),
                signer_pubkey_hex: hex::encode(vk.to_bytes()),
            });
        }

        let sig_arr = decode_canonical_lower_hex::<64>(&self.signature_hex).map_err(|reason| {
            ModelAttestationError::InvalidAdapterSignature {
                adapter_id: self.adapter_id.clone(),
                reason,
            }
        })?;
        let signature = Signature::from_bytes(&sig_arr);

        let digest = Self::signing_digest(base_model_sha256, trimmed_id, self.adapter_sha256);
        vk.verify_strict(digest.as_bytes(), &signature)
            .map_err(|err| ModelAttestationError::InvalidAdapterSignature {
                adapter_id: self.adapter_id.clone(),
                reason: err.to_string(),
            })
    }
}

/// Contrato de atestação do estado criptográfico do modelo em runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelAttestation {
    /// Resumo SHA-256 (32 bytes) dos pesos imutáveis do modelo base carregado.
    pub base_model_sha256: Digest32,
    /// Lista de adaptadores ativos (LoRA/PEFT), cada qual com assinatura Ed25519 verificável.
    #[serde(default)]
    pub active_adapters: Vec<SignedModelAdapter>,
    /// Indica se a proteção contra patches de memória em tempo de execução está habilitada.
    pub memory_patch_guard_enabled: bool,
    /// Vínculo opcional AACA (Seam S2 / Seam S4 / `AACA-I9`) ancorando `epistemic_state` e `formal_proof`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaca_binding: Option<AacaModelBinding>,
}

impl ModelAttestation {
    /// Calcula o resumo canônico SHA-256 prefixado por comprimento de toda a atestação de modelo,
    /// apropriado para ancoragem em `report_data` TEE e trilhas de auditoria.
    #[must_use]
    pub fn digest(&self) -> Digest32 {
        let mut hasher = Sha256::new();
        hasher.update(MODEL_ATTESTATION_DOMAIN);
        update_len_prefixed(&mut hasher, self.base_model_sha256.as_bytes());
        hasher.update([u8::from(self.memory_patch_guard_enabled)]);
        let count = u64::try_from(self.active_adapters.len()).unwrap_or(u64::MAX);
        hasher.update(count.to_le_bytes());
        for adapter in &self.active_adapters {
            update_len_prefixed(&mut hasher, adapter.adapter_id.trim().as_bytes());
            update_len_prefixed(&mut hasher, adapter.adapter_sha256.as_bytes());
            update_len_prefixed(&mut hasher, adapter.signer_pubkey_hex.trim().as_bytes());
            update_len_prefixed(&mut hasher, adapter.signature_hex.trim().as_bytes());
        }
        match &self.aaca_binding {
            Some(binding) => {
                hasher.update([1u8]);
                let state_tag: u8 = match binding.epistemic_state {
                    AacaEpistemicState::Hypothesis => 1,
                    AacaEpistemicState::EmpiricallyTested => 2,
                    AacaEpistemicState::CalibratedUnderShift => 3,
                    AacaEpistemicState::FormallyVerified => 4,
                    AacaEpistemicState::ProductionContained => 5,
                };
                hasher.update([state_tag]);
                match &binding.formal_proof {
                    Some(proof) => {
                        hasher.update([1u8]);
                        update_len_prefixed(&mut hasher, proof.property_id.trim().as_bytes());
                        update_len_prefixed(&mut hasher, proof.assumptions_digest.as_bytes());
                        update_len_prefixed(&mut hasher, proof.artifact_hash.as_bytes());
                        update_len_prefixed(&mut hasher, proof.proof_digest.as_bytes());
                        hasher.update([u8::from(proof.contains_sorry)]);
                    }
                    None => {
                        hasher.update([0u8]);
                    }
                }
            }
            None => {
                hasher.update([0u8]);
            }
        }
        let out: [u8; 32] = hasher.finalize().into();
        Digest32::from(out)
    }

    /// Valida em modo estritamente fail-closed:
    /// - `base_model_sha256` não nulo e compatível com `policy.expected_model_digest` (se definido);
    /// - `memory_patch_guard_enabled == true`;
    /// - ausência de `adapter_id` duplicado e assinatura Ed25519 válida (`verify_strict`) para cada
    ///   entrada de `active_adapters`.
    pub fn verify(&self, policy: &ModelAttestationPolicy) -> Result<(), ModelAttestationError> {
        if self.base_model_sha256.is_zero() {
            return Err(ModelAttestationError::ZeroBaseModelDigest);
        }

        if let Some(expected) = policy.expected_model_digest {
            if expected.is_zero() {
                return Err(ModelAttestationError::InvalidExpectedDigest(
                    "digest esperado não pode ser Digest32::ZERO".into(),
                ));
            }
            if self.base_model_sha256 != expected {
                return Err(ModelAttestationError::BaseModelDigestMismatch {
                    expected: expected.to_hex(),
                    actual: self.base_model_sha256.to_hex(),
                });
            }
        }

        if !self.memory_patch_guard_enabled {
            return Err(ModelAttestationError::MemoryPatchGuardDisabled);
        }

        let trusted_signers = policy.decoded_trusted_signers()?;
        let mut seen_ids = HashSet::with_capacity(self.active_adapters.len());
        for adapter in &self.active_adapters {
            let trimmed = adapter.adapter_id.trim();
            if trimmed.is_empty() {
                return Err(ModelAttestationError::EmptyAdapterId);
            }
            if !seen_ids.insert(trimmed.to_owned()) {
                return Err(ModelAttestationError::DuplicateAdapterId {
                    adapter_id: adapter.adapter_id.clone(),
                });
            }
            adapter.verify_signature(self.base_model_sha256, &trusted_signers)?;
        }

        if let Some(binding) = &self.aaca_binding {
            match &binding.formal_proof {
                Some(proof) => {
                    if proof.property_id.trim().is_empty() {
                        return Err(ModelAttestationError::EmptyFormalProofPropertyId);
                    }
                    if proof.assumptions_digest.is_zero() {
                        return Err(ModelAttestationError::ZeroFormalProofDigest {
                            field: "assumptions_digest",
                        });
                    }
                    if proof.proof_digest.is_zero() {
                        return Err(ModelAttestationError::ZeroFormalProofDigest {
                            field: "proof_digest",
                        });
                    }
                    if proof.contains_sorry {
                        return Err(ModelAttestationError::TaintedFormalProofSorry {
                            property_id: proof.property_id.clone(),
                        });
                    }
                    if proof.artifact_hash != self.base_model_sha256 {
                        return Err(ModelAttestationError::FormalProofArtifactHashMismatch {
                            expected: self.base_model_sha256.to_hex(),
                            actual: proof.artifact_hash.to_hex(),
                        });
                    }
                }
                None if binding.epistemic_state.requires_formal_proof() => {
                    return Err(ModelAttestationError::MissingFormalProofForFormallyVerified);
                }
                None => {}
            }
        }

        Ok(())
    }
}

/// Política de verificação de [`ModelAttestation`] aplicada pelo daemon ou verificador TEE.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelAttestationPolicy {
    /// Resumo SHA-256 esperado do modelo base (`--expected-model-digest`).
    /// Quando `Some(_)`, a presença de [`ModelAttestation`] na requisição torna-se obrigatória.
    pub expected_model_digest: Option<Digest32>,
    /// Lista opcional de chaves públicas Ed25519 (hexadecimal canônico minúsculo de 32 bytes,
    /// exatamente 64 caracteres `[0-9a-f]`, sem whitespace) autorizadas a assinar adaptadores.
    /// Quando vazia, qualquer chave pública Ed25519 válida e não fraca é aceita.
    pub trusted_adapter_signers: Vec<String>,
}

impl ModelAttestationPolicy {
    /// Constrói uma política exigindo exatamente o `expected_model_digest` informado.
    pub fn with_expected_model_digest(expected: Digest32) -> Result<Self, ModelAttestationError> {
        if expected.is_zero() {
            return Err(ModelAttestationError::InvalidExpectedDigest(
                "digest esperado não pode ser Digest32::ZERO".into(),
            ));
        }
        Ok(Self {
            expected_model_digest: Some(expected),
            trusted_adapter_signers: Vec::new(),
        })
    }

    /// Restringe os adaptadores ativos às chaves públicas Ed25519 confiáveis informadas.
    #[must_use]
    pub fn with_trusted_adapter_signers(mut self, signers: Vec<String>) -> Self {
        self.trusted_adapter_signers = signers;
        self
    }

    /// Indica se a política exige obrigatoriamente a presença de [`ModelAttestation`].
    #[must_use]
    pub fn requires_attestation(&self) -> bool {
        self.expected_model_digest.is_some()
    }

    /// Valida um `Option<&ModelAttestation>` em modo fail-closed conforme esta política.
    pub fn verify_optional(
        &self,
        attestation: Option<&ModelAttestation>,
    ) -> Result<(), ModelAttestationError> {
        match attestation {
            Some(att) => att.verify(self),
            None if self.requires_attestation() => Err(ModelAttestationError::MissingAttestation),
            None => Ok(()),
        }
    }

    fn decoded_trusted_signers(&self) -> Result<Vec<[u8; 32]>, ModelAttestationError> {
        let mut out = Vec::with_capacity(self.trusted_adapter_signers.len());
        for raw in &self.trusted_adapter_signers {
            let vk = decode_verifying_key(raw, "<trusted_adapter_signers>")?;
            out.push(vk.to_bytes());
        }
        Ok(out)
    }
}

/// Faz o parsing estritamente fail-closed da opção CLI `--expected-model-digest`.
///
/// Aceita 64 caracteres hexadecimais (com ou sem prefixo opcional `0x` ou `sha256:`),
/// rejeitando valores vazios, tamanho incorreto, caracteres inválidos ou `Digest32::ZERO`.
pub fn parse_expected_model_digest(raw: &str) -> Result<Digest32, ModelAttestationError> {
    let trimmed = raw.trim();
    let normalized = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("0x"))
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    if normalized.is_empty() {
        return Err(ModelAttestationError::InvalidExpectedDigest(
            "valor vazio".into(),
        ));
    }

    let digest = Digest32::from_hex(normalized)
        .map_err(|err| ModelAttestationError::InvalidExpectedDigest(err.to_string()))?;

    if digest.is_zero() {
        return Err(ModelAttestationError::InvalidExpectedDigest(
            "digest nulo (32 bytes zero) não é permitido".into(),
        ));
    }

    Ok(digest)
}

/// Deriva o campo `report_data` de 64 bytes vinculando o resumo canônico de [`ModelAttestation`]
/// ao domínio [`MODEL_ATTESTATION_DOMAIN`] para inclusão em quotes TDX/SGX.
#[must_use]
pub fn derive_model_attestation_report_data(attestation: &ModelAttestation) -> ReportData64 {
    let digest = attestation.digest();
    ReportData64::from(derive_report_data_with_domain(
        MODEL_ATTESTATION_DOMAIN,
        digest.as_bytes(),
    ))
}

/// Verifica em modo fail-closed uma [`ModelAttestation`] contra a política configurada e
/// comprova que o `report_data` do quote TDX corresponde exatamente ao resumo derivado.
#[cfg(feature = "tdx")]
pub fn verify_model_attestation_quote(
    meta: &TdxQuoteMetadata,
    attestation: &ModelAttestation,
    policy: &ModelAttestationPolicy,
) -> TeeResult<()> {
    attestation
        .verify(policy)
        .map_err(TeeError::verification_failed)?;
    let expected = derive_model_attestation_report_data(attestation);
    if meta.report_data != expected {
        return Err(TeeError::ReportDataMismatch {
            expected: expected.to_hex(),
            observed: meta.report_data.to_hex(),
        });
    }
    Ok(())
}

fn decode_verifying_key(
    hex_str: &str,
    adapter_id: &str,
) -> Result<VerifyingKey, ModelAttestationError> {
    if hex_str.is_empty() {
        return Err(ModelAttestationError::InvalidAdapterSignerKey {
            adapter_id: adapter_id.to_owned(),
            reason: "chave pública ausente".into(),
        });
    }
    let arr = decode_canonical_lower_hex::<32>(hex_str).map_err(|reason| {
        ModelAttestationError::InvalidAdapterSignerKey {
            adapter_id: adapter_id.to_owned(),
            reason,
        }
    })?;
    let vk = VerifyingKey::from_bytes(&arr).map_err(|err| {
        ModelAttestationError::InvalidAdapterSignerKey {
            adapter_id: adapter_id.to_owned(),
            reason: format!("ponto Ed25519 inválido: {err}"),
        }
    })?;
    if vk.is_weak() {
        return Err(ModelAttestationError::InvalidAdapterSignerKey {
            adapter_id: adapter_id.to_owned(),
            reason: "chave pública Ed25519 de ordem fraca rejeitada".into(),
        });
    }
    Ok(vk)
}

fn decode_canonical_lower_hex<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let expected_len = N * 2;
    if raw.len() != expected_len {
        return Err(format!(
            "hexadecimal canônico deve ter exatamente {expected_len} caracteres ({N} bytes), obtido {}",
            raw.len()
        ));
    }
    if !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(
            "hexadecimal não canônico: apenas [0-9a-f] minúsculo sem whitespace é permitido".into(),
        );
    }
    let bytes = hex::decode(raw).map_err(|err| format!("hexadecimal inválido: {err}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("esperado exatamente {N} bytes"))
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_le_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(byte: u8) -> Digest32 {
        Digest32::from([byte; 32])
    }

    #[test]
    fn parse_expected_model_digest_accepts_valid_and_rejects_invalid_or_zero() {
        let hex_ok = "aa".repeat(32);
        let parsed = parse_expected_model_digest(&hex_ok).expect("digest válido");
        assert_eq!(parsed, sample_digest(0xaa));

        let with_prefix = format!("sha256:{}", "bb".repeat(32));
        assert_eq!(
            parse_expected_model_digest(&with_prefix).expect("digest com prefixo sha256:"),
            sample_digest(0xbb)
        );

        assert!(matches!(
            parse_expected_model_digest(""),
            Err(ModelAttestationError::InvalidExpectedDigest(_))
        ));
        assert!(matches!(
            parse_expected_model_digest(&"00".repeat(32)),
            Err(ModelAttestationError::InvalidExpectedDigest(_))
        ));
        assert!(matches!(
            parse_expected_model_digest("abcd"),
            Err(ModelAttestationError::InvalidExpectedDigest(_))
        ));
    }

    #[test]
    fn model_attestation_verify_accepts_signed_adapters_and_active_patch_guard() {
        let base_digest = sample_digest(0x11);
        let signer = SigningKey::from_bytes(&[0x22u8; 32]);
        let adapter = SignedModelAdapter::sign(
            base_digest,
            "lora-compliance-v1",
            sample_digest(0x33),
            &signer,
        )
        .expect("assinar adaptador");
        let att = ModelAttestation {
            base_model_sha256: base_digest,
            active_adapters: vec![adapter],
            memory_patch_guard_enabled: true,
            aaca_binding: None,
        };
        let policy = ModelAttestationPolicy::with_expected_model_digest(base_digest)
            .expect("política válida")
            .with_trusted_adapter_signers(vec![hex::encode(signer.verifying_key().to_bytes())]);

        att.verify(&policy)
            .expect("atestação válida deve ser aceita");
    }

    #[test]
    fn model_attestation_digest_is_sensitive_to_every_field() {
        let base_digest = sample_digest(0x11);
        let signer = SigningKey::from_bytes(&[0x22u8; 32]);
        let adapter = SignedModelAdapter::sign(base_digest, "lora-a", sample_digest(0x33), &signer)
            .expect("assinar adaptador");
        let att = ModelAttestation {
            base_model_sha256: base_digest,
            active_adapters: vec![adapter],
            memory_patch_guard_enabled: true,
            aaca_binding: None,
        };
        let mut flipped_guard = att.clone();
        flipped_guard.memory_patch_guard_enabled = false;
        assert_ne!(att.digest(), flipped_guard.digest());

        let mut flipped_base = att.clone();
        flipped_base.base_model_sha256 = sample_digest(0x99);
        assert_ne!(att.digest(), flipped_base.digest());

        let mut with_aaca = att.clone();
        with_aaca.aaca_binding = Some(AacaModelBinding {
            epistemic_state: AacaEpistemicState::FormallyVerified,
            formal_proof: Some(AacaFormalProofRef {
                property_id: "A19.vjp_bounds".into(),
                assumptions_digest: sample_digest(0x44),
                artifact_hash: base_digest,
                proof_digest: sample_digest(0x55),
                contains_sorry: false,
            }),
        });
        assert_ne!(att.digest(), with_aaca.digest());

        let mut mutated_proof = with_aaca.clone();
        mutated_proof
            .aaca_binding
            .as_mut()
            .unwrap()
            .formal_proof
            .as_mut()
            .unwrap()
            .proof_digest = sample_digest(0x66);
        assert_ne!(with_aaca.digest(), mutated_proof.digest());
    }
}
